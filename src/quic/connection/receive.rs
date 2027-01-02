//! The calls that take the work of the peer and of time: `receive` and `drive`, the packets
//! and the frames that arrive, the timers, and the recovery of the packets that left.

use super::*;
use crate::hpack::rest_due;

impl Connection {
    /// Opens the packets of `datagrams`, the received region, which arrived on `path`. Runs the
    /// handshake on their CRYPTO data, and reads the frames of the streams. A packet that this end
    /// cannot open is discarded. Gives the next event, and stops there: call again with the same
    /// region and path while the call gives an event or [`Progress::Pending`]. Its turn gives no
    /// deadline: [`drive`](Self::drive) gives it, after the last [`transmit`](Self::transmit).
    ///
    /// A server takes the packets of each path, and follows its peer to the path of its newest
    /// packet. A client takes only the packets of its path, and of the path that it left.
    pub fn receive(&mut self, datagrams: &mut Datagrams, path: Path, now: Instant) -> (Option<Event>, Turn) {
        let mut work = Work::default();
        self.more = false;
        // Each packet of a region comes with the same time, and pays for the timers one time.
        if self.timed.replace(now) != Some(now)
            && let Err(error) = self.timers(now, &mut work)
        {
            self.outcome = Some(Err(error));
        }
        let mut joined = None;
        loop {
            // An event that waits goes up after the data that joined, which came before it.
            if joined.is_some() {
                if self.ending.is_some() || self.streams.tells() {
                    break;
                }
            } else if let Some(event) = self.next_event(&mut work, now) {
                return (Some(event), self.turn());
            }
            if self.outcome.is_some() {
                break;
            }
            if work.reached(&self.limits.turn) {
                // The timers of the next call go on with a scan that the limit stopped.
                (self.more, self.timed) = (true, None);
                break;
            }
            let ecn = datagrams.ecn;
            let datagram = datagrams.next_datagram();
            if let Some(bytes) = datagram {
                let traffic = &mut self.traffic;
                traffic.received_datagrams = traffic.received_datagrams.saturating_add(1);
                traffic.received_bytes = traffic.received_bytes.saturating_add(bytes.len() as u64);
                if let Some(capture) = &self.capture {
                    capture.datagram(
                        now,
                        &Datagram {
                            from: path.peer,
                            to: path.local,
                            ecn,
                            bytes,
                        },
                    );
                }
            }
            let suffix = datagram.and_then(endpoint::reset_suffix).copied();
            let Some(next) = datagrams.next_packet(V1) else {
                if joined.is_none() && self.reopen(&mut work, now) {
                    continue;
                }
                break;
            };
            let opened = match next {
                Ok(packet) if self.ending.is_some() => {
                    self.heard(&packet, path, &mut work);
                    None
                }
                Ok(packet) => self
                    .packet(packet, path, &mut work, now, ecn)
                    .unwrap_or_else(|failure| {
                        self.fail(failure, now);
                        None
                    }),
                Err(_) => {
                    work.add(1, 1);
                    None
                }
            };
            if let Some((reading, packet)) = opened {
                match self.frames(&mut work, reading, Payload::Region(packet, &mut joined)) {
                    Ok(Some(event)) => return (Some(event), self.turn()),
                    Ok(None) => {}
                    Err(failure) => self.fail(failure, now),
                }
            } else if suffix.is_some_and(|tail| self.matches_reset(&tail, path.peer))
                && let Err(error) = self.stateless_reset(now)
            {
                self.outcome = Some(Err(error));
            }
        }
        let event = joined.map(|fresh| fresh.event(datagrams.joined()));
        self.more |= event.is_some();
        (event, self.turn())
    }

    /// Counts a datagram of the peer for a closing end, which reads no packet. A copy of the
    /// CONNECTION_CLOSE frame answers datagram 1, 2, 4, 8, and so on (RFC 9000, section 10.2.1).
    /// The datagram also pays for the frame on a path with no validation, so a server that waits
    /// for its credit sends the frame (RFC 9000, section 10.2.3).
    fn heard(&mut self, packet: &packet::Protected<'_>, path: Path, work: &mut Work) {
        work.add(packet.header().end(), 0);
        let (bytes, first) = packet.datagram();
        let Header::Protected { kind, dcid, .. } = *packet.header() else {
            return;
        };
        if !first || !self.ours(kind, dcid) {
            return;
        }
        // A client path has no amplification limit, so this counts only for a server.
        if path == self.paths.active.addresses {
            self.paths.received(path, bytes as u64);
        }
        if let Some(ending) = &mut self.ending {
            ending.heard = ending.heard.saturating_add(1);
            ending.send |= ending.close.is_some() && ending.heard.is_power_of_two();
        }
    }

    /// Whether a packet of `kind` to `dcid` is for this connection: its destination is a
    /// connection ID that this end issued, or the first destination of the client while the
    /// server has its Initial keys, or for a 0-RTT packet while the server takes early data.
    fn ours(&self, kind: PacketKind, dcid: ConnectionId) -> bool {
        let first = match (&self.end, kind) {
            (End::Server { .. }, PacketKind::Initial) => !self.spaces[0].discarded,
            (End::Server { early, .. }, PacketKind::ZeroRtt) => early.is_some(),
            _ => false,
        };
        self.ids.issues(dcid) || (first && dcid == self.retry_cid.unwrap_or(self.original_cid))
    }

    /// Runs the timers at `now`, and the work that waits: the events of the streams, the frames
    /// after an event, and the handshake work that a limit of a turn or the budget stopped. Gives
    /// the next event. Call it at the deadline of the last turn, when the poll of
    /// [`capacity_wait`](Self::capacity_wait) is ready, after the last [`transmit`](Self::transmit),
    /// and again while it gives an event or [`Progress::Pending`].
    ///
    /// The deadline is `now` when the call ended a timer, or went on with the handshake or a packet.
    /// Its output waits, so call [`transmit`](Self::transmit) again at once.
    pub fn drive(&mut self, now: Instant) -> (Option<Event>, Turn) {
        let mut work = Work::default();
        self.more = false;
        if let Err(error) = self.timers(now, &mut work) {
            self.outcome = Some(Err(error));
        }
        let event = self.next_event(&mut work, now);
        if self.live().is_err() {
            self.channels.retire();
            self.held.wait = None;
        }
        // A scan that a limit of the turn stopped goes on in the next turn, and so does a packet
        // whose keys came.
        self.more |= work.reached(&self.limits.turn) || (event.is_none() && self.reopen(&mut work, now));
        self.worked |= work.frames > 0;
        let mut turn = self.turn();
        match turn.progress {
            // The host drives again at once after `Pending`, and that turn gives the deadline.
            Progress::Pending | Progress::Terminal(_) => {}
            Progress::Blocked(_) if core::mem::take(&mut self.worked) => turn.deadline = Some(Deadline::at(now)),
            Progress::Blocked(_) => match self.deadline() {
                Ok(at) => turn.deadline = earlier(at, self.rest(now)).map(Deadline::at),
                Err(error) => {
                    self.outcome = Some(Err(error));
                    turn = self.turn();
                }
            },
        }
        (event, turn)
    }

    /// Gives the next event: the events of the streams that wait, and then those of the frames of the
    /// packet that the engine reads. The end of the connection comes after the events of the frames
    /// before it. Else runs the handshake.
    fn next_event(&mut self, work: &mut Work, now: Instant) -> Option<Event> {
        self.wait = None;
        for _ in 0..2 {
            if self.told {
                return None;
            }
            if let Some(outcome) = self.outcome {
                self.told = true;
                return Some(Event::Closed(outcome));
            }
            if let Some(flow) = self.sides.notify_probe.take() {
                self.more = true;
                return Some(Event::SideProbe(flow));
            }
            let event = match self.streams.event(work, &self.limits.turn) {
                None if let Some((reading, view)) = self.reading.take() => {
                    self.frames(work, reading, Payload::View(view))
                }
                None if !self.streams.tells()
                    && let Some(ending) = &self.ending =>
                {
                    self.told = true;
                    Ok(Some(Event::Closed(ending.outcome)))
                }
                event => Ok(event),
            };
            match event {
                Ok(Some(event)) => {
                    self.more = true;
                    return Some(event);
                }
                Ok(None) => {}
                Err(failure) => self.fail(failure, now),
            }
        }
        if self.outcome.is_none()
            && self.ending.is_none()
            && let Err(failure) = self.advance(work, now)
        {
            self.fail(failure, now);
        }
        None
    }

    /// The result of a call, with no deadline: only a drive computes the timers, so a packet
    /// does not pay for them.
    fn turn(&self) -> Turn {
        let progress = match self.outcome {
            Some(outcome) => Progress::Terminal(outcome),
            None if self.more => Progress::Pending,
            None => Progress::Blocked(self.wait.unwrap_or(Blocked::Input)),
        };
        Turn {
            progress,
            deadline: None,
        }
    }

    /// Gives the free memory of the tables back when nothing waited for an ACK for
    /// [`REST_DELAY`](crate::hpack::REST_DELAY), and gives the time of that rest while they have more
    /// than [`REST_BYTES`].
    fn rest(&mut self, now: Instant) -> Option<Instant> {
        let spaces = self.spaces.iter();
        let waits = spaces.clone().any(|space| space.history.pto_start().is_some());
        let spare = || {
            let spaces = spaces.map(|space| space.ranges.spare() + free(&space.retry));
            self.paths.spare() + self.streams.spare() + spaces.sum::<usize>()
        };
        if waits || spare() <= REST_BYTES {
            self.rest = None;
        } else if rest_due(&mut self.rest, now) {
            for space in &mut self.spaces {
                // Bare ACKs leave. A packet with a frame that can go out again stays.
                space.history.discard(&mut self.paths, |_| false);
                space.charge.rest(&mut space.retry);
                space.ranges.rest();
            }
            self.paths.rest();
            self.streams.rest();
        }
        self.rest.map(Deadline::instant)
    }

    /// The earliest timer of the connection.
    fn deadline(&self) -> Result<Option<Instant>, Error> {
        if let Some(ending) = &self.ending {
            // An end with no period ends when its frame is out, and at the handshake deadline at
            // the latest.
            return Ok(ending.until.or(self.handshake_deadline));
        }
        let previous = self
            .one_rtt
            .as_ref()
            .and_then(|keys| keys.previous.as_ref().map(|(_, until)| *until));
        let early = match &self.end {
            End::Server { early: Some(early), .. } => early.until,
            _ => None,
        };
        let handshake = if self.confirmed { None } else { self.handshake_deadline };
        let verdict = self.pending.as_ref().and_then(|pending| pending.deadline);
        let validation = self.paths.validation.as_ref().map(|validation| validation.until);
        let probe = self.paths.probe.as_ref();
        Ok([
            self.idle_deadline()?,
            self.keep_alive_at()?,
            handshake,
            verdict.map(Deadline::instant),
            validation,
            probe.and_then(Probe::challenge_at),
            probe.map(|probe| probe.until),
            previous,
            early,
            self.spaces[Level::Data as usize].ranges.waits,
            self.recovery_timer().map(|(at, _)| at),
            self.paths.active.pacing_wait,
        ]
        .into_iter()
        .fold(None, earlier))
    }

    fn idle_deadline(&self) -> Result<Option<Instant>, Error> {
        self.idle
            .map(|idle| after(self.last_activity, idle.max(3 * self.pto())))
            .transpose()
    }

    /// The loss timer takes priority over a probe in any space (RFC 9002, section 6).
    fn recovery_timer(&self) -> Option<(Instant, Alarm)> {
        let loss = Level::ALL
            .into_iter()
            .filter_map(|l| self.spaces[l as usize].history.loss_time.map(|at| (at, Alarm::Loss(l))))
            .chain(self.sides.deadline().map(|at| (at, Alarm::SideLoss)))
            .min_by_key(|(at, _)| at.as_nanos());
        if loss.is_some()
            || self.paths.active.amplification_credit == Some(0)
            || self.paths.active.amplification_blocked
            || self.spaces.iter().any(|space| space.probe > 0)
        {
            return loss;
        }
        let delay = |base: Instant, pto: Duration| {
            let nanos = pto
                .as_nanos()
                .checked_mul(1u128.checked_shl(self.paths.active.backoff)?)?
                .try_into()
                .ok()?;
            base.checked_add(Duration::from_nanos(nanos)).ok()
        };
        let parent = |base, level| {
            let pto = if level == Level::Data {
                self.pto()
            } else {
                self.paths.active.pto(Duration::ZERO)
            };
            delay(base, pto).map(|at| (at, Alarm::Probe(level)))
        };
        Level::ALL
            .into_iter()
            .filter_map(|level| {
                self.spaces[level as usize]
                    .history
                    .pto_start()
                    .filter(|_| level != Level::Data || self.confirmed)
                    .and_then(|base| parent(base, level))
            })
            .chain(
                self.sides
                    .probe_start()
                    .and_then(|(base, flow)| delay(base, self.pto()).map(|at| (at, Alarm::SideProbe(flow)))),
            )
            .min_by_key(|(at, _)| at.as_nanos())
            .or_else(|| {
                if self.validated() {
                    return None;
                }
                let level = if self.spaces[Level::Handshake as usize].keys.is_some() {
                    Level::Handshake
                } else {
                    Level::Initial
                };
                parent(self.validation_at, level)
            })
    }

    fn validated(&self) -> bool {
        self.confirmed
            || matches!(self.end, End::Server { .. })
            || self.spaces[Level::Handshake as usize].history.largest.is_some()
    }

    /// Ends the connection at its idle or handshake deadline, with no packet (RFC 9000, section
    /// 10.1), and at the end of its closing or draining period. Drops the old key and the 0-RTT keys
    /// of the peer at their deadlines, and leaves a path that gave no answer in the time of its
    /// validation. When the peer gave no connection ID for the path before that one, the connection
    /// ends there.
    fn timers(&mut self, now: Instant, work: &mut Work) -> Result<(), Error> {
        if self.outcome.is_some() {
            return Ok(());
        }
        self.check_clock(now)?;
        if !reached(self.deadline()?, now)? {
            return Ok(());
        }
        // A timer that ended counts as a frame, because both can make output.
        work.add(0, 1);
        if let Some(ending) = self.ending {
            self.outcome = Some(ending.outcome);
            return Ok(());
        }
        if reached(self.paths.active.pacing_wait, now)? {
            self.paths.active.pacing_wait = None;
        }
        if reached(self.idle_deadline()?, now)? {
            self.log_close(now, Initiator::Local, &qlog::Close::IdleTimeout);
            return Err(IDLE);
        }
        if reached(self.keep_alive_at()?, now)?
            && let Some((_, pinged)) = &mut self.keep_alive
        {
            *pinged = now;
            self.ping = true;
        }
        if !self.confirmed && reached(self.handshake_deadline, now)? {
            return Err(HANDSHAKE_LATE);
        }
        let ranges = &mut self.spaces[Level::Data as usize].ranges;
        if reached(ranges.waits, now)? {
            (ranges.due, ranges.waits) = (true, None);
        }
        if let Some(keys) = &mut self.one_rtt
            && reached(keys.previous.as_ref().map(|(_, until)| *until), now)?
        {
            keys.previous = None;
        }
        if let End::Server { early, .. } = &mut self.end
            && reached(early.as_ref().and_then(|early| early.until), now)?
        {
            *early = None;
        }
        // The connection returns to its last validated path, with the delivery state of that path
        // (RFC 9000, sections 8.2.4 and 9.3.2). A connection that cannot return has no path.
        let validation = self.paths.validation.as_ref();
        let ended = validation.filter(|validation| validation.until.as_nanos() <= now.as_nanos());
        if let Some(fallback) = ended.map(|validation| validation.fallback.addresses)
            && !self.moved(fallback, now)?
        {
            return Err(NO_PATH);
        }
        self.probe_ended(now)?;
        if let Some((at, alarm)) = self.recovery_timer()
            && reached(Some(at), now)?
        {
            match alarm {
                Alarm::Loss(level) => {
                    self.detect_loss(level, now, work)?;
                }
                Alarm::SideLoss => self.sides.timers(&mut self.paths, now, (work, &self.limits.turn))?,
                Alarm::Probe(level) => self.probe(level, work),
                Alarm::SideProbe(flow) => {
                    self.sides.probe(flow, now);
                    self.probe(Level::Data, work);
                }
            }
        }
        Ok(())
    }

    /// A probe timeout of `level` ended (RFC 9002, section 6.2.4).
    fn probe(&mut self, level: Level, work: &mut Work) {
        self.resend(level, work);
        let path = &mut self.paths.active;
        path.backoff = path.backoff.saturating_add(1);
        path.mtu.timed_out();
    }

    /// Makes the next [`PROBES`] datagrams probes, with a packet of `level` and of each other space
    /// with data in flight (RFC 9002, sections 6.2.3 and 6.2.4).
    fn resend(&mut self, level: Level, work: &mut Work) {
        for other in Level::ALL {
            let in_flight = self.spaces[other as usize].history.pto_start().is_some();
            if other == level || (in_flight && self.sealing(other).is_some()) {
                self.spaces[other as usize].probe = PROBES;
                self.requeue_oldest(other, work);
            }
        }
    }

    /// A probe datagram left. A space with nothing more to send repeats its oldest data in the
    /// next one, so the loss of one datagram does not cost a probe timeout. A PING goes one time.
    pub(super) fn probed(&mut self) {
        for level in Level::ALL {
            let space = &mut self.spaces[level as usize];
            space.probe = space.probe.saturating_sub(1);
            if space.probe > 0 && !self.has_data(level) {
                self.requeue_oldest(level, &mut Work::default());
                self.spaces[level as usize].probe = u8::from(self.has_data(level));
            }
        }
    }

    /// Queues the frames of the oldest packets of `level` that wait for their acknowledgement, one
    /// packet for each probe, and the challenge of a path that waits for its validation.
    fn requeue_oldest(&mut self, level: Level, work: &mut Work) {
        let turn = self.limits.turn;
        let (history, paths, _, again) = self.sent(level);
        history.take_oldest(paths, (work, &turn), again);
        if let Some(validation) = &mut self.paths.validation {
            validation.send = true;
        }
    }

    /// The sent packets of `level`, their paths, the trace, and the call that queues the frame of a
    /// record for a new packet: its packet is lost, or a probe sends it again. The call gives
    /// `false`, and changes nothing, when the budget has no room for a lost range.
    fn sent(&mut self, level: Level) -> (&mut History, &mut Paths, Option<&Trace>, impl FnMut(Record) -> bool) {
        let space = &mut self.spaces[level as usize];
        let (retry, charge) = (&mut space.retry, &mut space.charge);
        let again = |record| {
            match record {
                record @ (Record::IssueId(_) | Record::RetireId(_) | Record::NewToken) => self.ids.lost(record),
                // The recovery layer takes these records.
                Record::Challenge | Record::Mtu(_) => {}
                Record::HandshakeDone => self.handshake_done = true,
                Record::Limit(_) | Record::Control(_, _) => self.streams.lost_control(record),
                Record::Channel(channel, frame) => self.channels.lost(channel, frame),
                Record::Range(range) => {
                    if charge.grow(retry, 1).is_err() {
                        return false;
                    }
                    retry.push_back(range);
                }
            }
            true
        };
        (&mut space.history, &mut self.paths, self.qlog.as_ref(), again)
    }

    /// The peer did not get the data of `level` in flight: sends it again before the probe timeout,
    /// one time for each level (RFC 9002, section 6.2.3).
    fn hurry(&mut self, level: Level, work: &mut Work) {
        let space = &mut self.spaces[level as usize];
        if space.history.pto_start().is_some() && !core::mem::replace(&mut space.hurried, true) {
            self.resend(level, work);
        }
    }

    /// Keeps a copy of `packet` of `kind`, which arrived on `path` ahead of its keys, while fewer
    /// than [`AHEAD_MAX`] wait and the budget has room. A packet of a space whose keys are gone
    /// drops.
    fn hold(
        &mut self,
        packet: packet::Protected<'_>,
        kind: PacketKind,
        path: Path,
        (ecn, received_at): (Ecn, Instant),
        work: &mut Work,
    ) -> Result<(), Failure> {
        // With no Handshake keys after rustls read each Initial byte that arrived, the rest of the
        // Initial data of the server was lost.
        let (initial, handshake) = (&self.spaces[0], &self.spaces[Level::Handshake as usize]);
        if matches!(self.end, End::Client { .. })
            && handshake.keys.is_none()
            && !handshake.discarded
            && initial.receive.consumed() == initial.received
        {
            self.hurry(Level::Initial, work);
        }
        let bytes = packet.bytes();
        if self.ahead.len() == AHEAD_MAX || self.spaces[Level::of(kind) as usize].discarded {
            return Ok(());
        }
        let Ok(_storage) = self.budget.reserve((bytes.len() + size_of::<Ahead>()) as u64) else {
            return Ok(());
        };
        if self.ahead.try_reserve_exact(1).is_ok()
            && let Ok(bytes) = crate::host::try_copy(bytes)
        {
            self.ahead.push(Ahead {
                bytes,
                kind,
                path,
                ecn,
                received_at,
                _storage,
            });
        }
        Ok(())
    }

    /// Opens the oldest packet that waits for keys that this end has now, at `now`. Gives whether
    /// one opened. The store leaves with its last packet, and at the end of the connection.
    fn reopen(&mut self, work: &mut Work, now: Instant) -> bool {
        if self.ending.is_some() {
            self.ahead = Vec::new();
        }
        let ready = |kind| match kind {
            PacketKind::OneRtt => self.facts.is_some(),
            // rustls accepts or refuses the early data when it gives the 1-RTT keys.
            PacketKind::ZeroRtt => self.one_rtt.is_some(),
            kind => self.spaces[Level::of(kind) as usize].keys.is_some(),
        };
        if self.reading.is_some() {
            return false;
        }
        let Some(at) = self.ahead.iter().position(|ahead| ready(ahead.kind)) else {
            return false;
        };
        let ahead = self.ahead.remove(at);
        if self.ahead.is_empty() {
            self.ahead = Vec::new();
        }
        let mut region = Datagrams::new(Backing::from(ahead.bytes), None, self.local_cid.as_bytes().len());
        if let Some(Ok(packet)) = region.next_packet(V1) {
            match self.packet(packet, ahead.path, work, now, ahead.ecn) {
                Ok(Some((mut reading, packet))) => {
                    // So the delay of its acknowledgement has the wait for the keys (RFC 9000,
                    // section 13.2.5).
                    reading.received_at = ahead.received_at;
                    self.reading = Some((reading, packet.payload()));
                }
                Ok(None) => {}
                Err(failure) => self.fail(failure, now),
            }
        }
        true
    }

    pub(super) fn limited(&self) -> bool {
        self.paths.active.room() < self.datagram_bytes() as u64
            || self.sides.waiting()
            || Level::ALL.into_iter().any(|l| self.has_data(l))
    }

    pub(super) fn ack_delay(&self, encoded: u64) -> Duration {
        self.peer.map_or(Duration::ZERO, |peer| {
            let delay = Duration::from_micros(encoded.saturating_mul(1 << peer.ack_delay_exponent));
            if self.confirmed {
                delay.min(peer.ack_delay_max)
            } else {
                delay
            }
        })
    }

    /// Takes an ACK frame of `level`. Gives `false` when a limit of the turn stopped its walk: give
    /// the same frame in the next turn.
    fn acknowledge(&mut self, level: Level, ack: &Ack<'_>, now: Instant, work: &mut Work) -> Result<bool, Failure> {
        let space = &self.spaces[level as usize];
        if ack.largest >= space.next {
            return Err(Failure::transport(
                ErrorCode::PROTOCOL_VIOLATION,
                if ack.ecn.is_some() { 3 } else { 2 },
                VIOLATION,
            ));
        }
        let mut delay = Duration::ZERO;
        if level == Level::Data {
            if let Some(keys) = &mut self.one_rtt
                && keys.first_sent.is_some_and(|first| ack.largest >= first)
            {
                keys.acknowledged = true;
            }
            delay = self.ack_delay(ack.delay);
        }
        let waiting = self.limited();
        let limited = self.paths.active.limited(now, waiting);
        let space = &mut self.spaces[level as usize];
        let turn = (&mut *work, &self.limits.turn);
        let Some(acked) = space
            .history
            .ack(ack, &mut self.paths, now, delay, turn, |record| match record {
                Record::Range(DataRange::Crypto { offset, len }) => {
                    let refunded = self.output.refund(space.send.acknowledged(offset, len));
                    assert!(refunded.is_ok(), "the output charge holds each CRYPTO message");
                }
                record @ (Record::RetireId(_) | Record::NewToken) => self.ids.acknowledged(record),
                Record::Channel(channel, frame) => self.channels.acknowledged(channel, frame),
                other => self.streams.acknowledged(other),
            })?
        else {
            return Ok(false);
        };
        if acked.eliciting {
            space.probe = 0;
            self.validation_at = now;
            if self.validated() {
                self.paths.active.backoff = 0;
            }
        }
        let congestion = self.detect_loss(level, now, work)?;
        self.paths.active.acknowledged(acked, now, limited && !congestion);
        if let Some(trace) = &mut self.qlog {
            trace.metrics(now, self.paths.active.metrics());
        }
        Ok(true)
    }

    fn detect_loss(&mut self, level: Level, now: Instant, work: &mut Work) -> Result<bool, Error> {
        let early = match self.end {
            End::Client { early_sent, .. } if level == Level::Data => early_sent,
            _ => 0,
        };
        let turn = self.limits.turn;
        let (history, paths, trace, again) = self.sent(level);
        let gone = |number, reordered| {
            if let Some(trace) = trace {
                let kind = if number < early {
                    PacketKind::ZeroRtt
                } else {
                    level.kind()
                };
                trace.lost(now, kind, number, reordered);
            }
        };
        history.detect(paths, now, (work, &turn), gone, again)
    }

    /// Opens one packet, which arrived on `path`. Gives it with the place of its first frame, and
    /// `None` for a packet that this end discards or holds.
    fn packet<'a>(
        &mut self,
        packet: packet::Protected<'a>,
        path: Path,
        work: &mut Work,
        now: Instant,
        ecn: Ecn,
    ) -> Result<Option<(Reading, packet::Packet<'a>)>, Failure> {
        work.add(packet.header().end(), 0);
        let active = path == self.paths.active.addresses;
        let Header::Protected { kind, dcid, scid, .. } = *packet.header() else {
            if !active {
                return Ok(None);
            }
            if matches!(self.end, End::Client { .. })
                && matches!(packet.header(), Header::Negotiation { .. })
                && packet::Negotiation::of(
                    (packet.bytes(), packet.header()),
                    (&self.original_cid, &self.local_cid, super::super::Version::V1),
                    self.initial_peer.is_some() || self.retry_cid.is_some(),
                ) == packet::Negotiation::Abandon
            {
                self.outcome = Some(Err(Error::new(
                    Kind::Unsupported,
                    "the peer offered no supported QUIC version",
                )));
                return Ok(None);
            }
            if let Header::Retry { dcid, scid, token, .. } = packet.header()
                && matches!(self.end, End::Client { .. })
                && self.retry_cid.is_none()
                && self.initial_peer.is_none()
                && self.local_cid == *dcid
                && *scid != self.original_cid
                && !token.is_empty()
                && token.len() <= CLIENT_TOKEN_MAX
                && packet::retry_is_valid(V1, packet.bytes(), &self.original_cid)
                && let Ok(token) = self.copy_token(&packet.bytes()[token.clone()])
            {
                let space = &mut self.spaces[0];
                space.history.discard(&mut self.paths, |_| true);
                space.retry.clear();
                space.install(packet::initial_keys(V1, scid, Side::Client));
                space.send.rewind();
                space.probe = 0;
                // The server dropped the 0-RTT packets too (RFC 9000, section 17.2.3), so their
                // frames go out again.
                let (history, paths, _, again) = self.sent(Level::Data);
                history.discard(paths, again);
                // The connection starts again, with the connection ID of the Retry packet.
                self.paths.switch(PathState::new(
                    path,
                    *scid,
                    self.limits.datagram_bytes_max,
                    self.limits.congestion_control,
                ))?;
                self.initial_token = Some(token);
                self.retry_cid = Some(*scid);
                self.validation_at = now;
            }
            return Ok(None);
        };
        let server = matches!(self.end, End::Server { .. });
        let ours = self.ours(kind, dcid);
        let (bytes, first) = packet.datagram();
        // Each datagram counts one time, for the address that it came from. The active path counts
        // each datagram of the connection, also one that this end then discards (RFC 9000, section
        // 8.1).
        if server && first && ours && active {
            self.paths.received(path, bytes as u64);
        }
        if server && kind == PacketKind::Initial && bytes < DATAGRAM_MIN {
            return Ok(None);
        }
        if !ours {
            return Ok(None);
        }
        let level = Level::of(kind);
        let one_rtt = kind == PacketKind::OneRtt;
        // Another path carries only 1-RTT packets, after the handshake is confirmed. A server takes
        // each path. A client takes only the path that it left, the path to the preferred address
        // of the server, and after its move there, the path of the handshake, where the server
        // sends until it validates its preferred address. It takes no other address of the server
        // (RFC 9000, sections 9 and 9.6).
        let known = self
            .paths
            .validation
            .as_ref()
            .is_some_and(|validation| validation.fallback.addresses == path)
            || self.paths.probe.as_ref().is_some_and(|probe| probe.path == path)
            || matches!(self.end, End::Client { left: Some(left), .. } if left == path);
        if !active && !(one_rtt && self.confirmed && (server || known)) {
            return Ok(None);
        }
        // A client takes the connection ID of the server from its first Initial packet, and drops
        // each later packet with another one (RFC 9000, section 7.2).
        if !one_rtt && self.initial_peer.is_some_and(|first| first != scid) {
            return Ok(None);
        }
        let space = &self.spaces[level as usize];
        let expected = space.ranges.largest().map_or(0, |largest| largest + 1);
        let opened = match kind {
            PacketKind::ZeroRtt => {
                let End::Server { early: Some(early), .. } = &self.end else {
                    return Ok(None);
                };
                let Some(keys) = &early.keys else {
                    return self.hold(packet, kind, path, (ecn, now), work).map(|()| None);
                };
                // The client sends the frames of a packet past the limit again after the handshake.
                if packet.bytes().len() as u64 > early.left {
                    return Ok(None);
                }
                packet
                    .unmask(&*keys.header, expected)
                    .and_then(|unmasked| unmasked.open(&*keys.packet))
                    .map(|packet| (packet, false, true))
            }
            PacketKind::OneRtt => {
                // No 1-RTT packet is read before the handshake completes (RFC 9001, section
                // 5.7).
                let Some(keys) = self.one_rtt.as_mut().filter(|_| self.facts.is_some()) else {
                    return self.hold(packet, kind, path, (ecn, now), work).map(|()| None);
                };
                let unmasked = match packet.unmask(&*keys.remote.header, expected) {
                    Ok(unmasked) => unmasked,
                    Err(_) => return Ok(None),
                };
                // A packet of the other phase is of the previous phase while the old key stays and
                // its number is below each packet of this phase, and else of the next phase (RFC
                // 9001, section 6.3). The next phase starts only above each packet of this phase.
                let number = unmasked.number();
                let (old, forward) = keys
                    .received
                    .map_or((true, true), |(low, high)| (number < low, number > high));
                match (unmasked.key_phase() == keys.phase, &keys.previous) {
                    (true, _) => unmasked.open(&*keys.remote.packet).map(|packet| (packet, false, true)),
                    (false, Some((previous, _))) if old => {
                        unmasked.open(&**previous).map(|packet| (packet, false, true))
                    }
                    (false, _) => unmasked.open(&*keys.next.remote).map(|packet| (packet, true, forward)),
                }
            }
            PacketKind::Initial | PacketKind::Handshake => {
                let Some(keys) = &space.keys else {
                    return self.hold(packet, kind, path, (ecn, now), work).map(|()| None);
                };
                packet
                    .unmask(&*keys.remote.header, expected)
                    .and_then(|unmasked| unmasked.open(&*keys.remote.packet))
                    .map(|packet| (packet, false, true))
            }
        };
        let (packet, updated, forward) = match opened {
            Ok(opened) => opened,
            Err(OpenError::Authentication) => return self.authentication_failed(level).map(|()| None),
            Err(OpenError::Short) => return Ok(None),
            Err(OpenError::Violation) => return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 0, VIOLATION)),
        };
        // The newer keys protect a packet below one of the older keys (RFC 9001, section 6.4).
        if !forward {
            return Err(Failure::transport(
                ErrorCode::KEY_UPDATE_ERROR,
                0,
                Error::new(
                    Kind::Malformed,
                    "the QUIC peer protected a lower packet number with newer keys",
                ),
            ));
        }
        let number = packet.number();
        if self.spaces[level as usize].ranges.seen(number) {
            return Ok(None);
        }
        if let Some(trace) = &self.qlog {
            let scid = (!one_rtt).then_some(scid);
            let exponent = self
                .peer
                .as_ref()
                .map_or(ACK_DELAY_EXPONENT_DEFAULT, |p| p.ack_delay_exponent);
            trace.packet(
                now,
                false,
                &qlog::Packet {
                    header: qlog::Header {
                        kind,
                        number,
                        dcid,
                        scid,
                    },
                    length: packet.wire_bytes(),
                    payload: packet.plaintext(),
                    ack_delay_exponent: exponent,
                },
            );
        }
        // After its move to its preferred address, a server drops each newer packet that arrives
        // at the address that it left, and reads a delayed one (RFC 9000, section 9.6.2).
        if let End::Server {
            left: Some((local, largest)),
            ..
        } = self.end
            && level == Level::Data
            && path.local == local
            && number > largest
        {
            return Ok(None);
        }
        // Another address counts only a datagram whose first packet opens, so no forged datagram
        // changes its credit.
        if server && first && !active {
            self.paths.received(path, bytes as u64);
        }
        if updated {
            // The peer updated its keys: this end follows in its next packet (RFC 9001, section
            // 6.2).
            let until = after(now, 3 * self.pto())?;
            if let Some(keys) = &mut self.one_rtt {
                keys.update(until);
                // As after an update of this end: the first packet of the phase elicits an
                // acknowledgement, which the next update needs.
                self.ping = true;
            }
        }
        if let End::Server { early: Some(early), .. } = &mut self.end {
            if kind == PacketKind::ZeroRtt {
                early.left -= packet.wire_bytes() as u64;
            } else if one_rtt && early.until.is_none() {
                let path = &self.paths.active;
                early.until = Some(after(now, 3 * path.pto(path.ack_delay_max))?);
            }
        }
        if one_rtt
            && let Some(keys) = &mut self.one_rtt
            && keys.phase == packet.key_phase()
        {
            keys.received = Some(
                keys.received
                    .map_or((number, number), |(low, high)| (low.min(number), high.max(number))),
            );
        }
        if !server && level == Level::Initial && self.initial_peer.is_none() {
            self.paths.active.remote_cid = scid;
            self.initial_peer = Some(scid);
        }
        // A server drops the Initial keys when a Handshake packet of the client opens (RFC 9001,
        // section 4.9.1).
        if server && level == Level::Handshake && !self.spaces[0].discarded {
            self.paths.active.amplification_credit = None;
            self.paths.active.amplification_blocked = false;
            self.discard(Level::Initial);
        }
        self.received = true;
        self.last_activity = now;
        let reading = Reading {
            destination: dcid,
            path,
            probing: true,
            kind,
            at: 0,
            number,
            received_at: now,
            ecn,
            eliciting: false,
            first_datagram: None,
            accepted: false,
            refused: false,
        };
        Ok(Some((reading, packet)))
    }

    /// Counts a packet of `level` that failed authentication. The packets of each level that
    /// failed count together, and the connection ends past the integrity limit of the suite of
    /// `level` (RFC 9001, section 6.6).
    fn authentication_failed(&mut self, level: Level) -> Result<(), Failure> {
        self.failures = self.failures.saturating_add(1);
        let limit = self
            .keys(level)
            .map_or(u64::MAX, |(_, remote)| remote.packet.integrity_limit());
        if self.failures > limit {
            return Err(Failure::transport(
                ErrorCode::AEAD_LIMIT_REACHED,
                0,
                Error::new(
                    Kind::Malformed,
                    "the QUIC packets that failed authentication reached their limit",
                ),
            ));
        }
        Ok(())
    }

    /// Keeps the rest of an opened packet for the next call, and gives the event of the data that
    /// joined.
    fn keep(&mut self, reading: Reading, payload: Payload<'_>) -> Option<Event> {
        let (event, frames) = match payload {
            Payload::Region(packet, joined) => {
                let (data, frames) = packet.freeze();
                (joined.take().map(|fresh| fresh.event(data)), frames)
            }
            Payload::View(view) => (None, view),
        };
        self.reading = Some((reading, frames));
        self.more |= event.is_some();
        event
    }

    /// Reads the frames of an opened packet. The data of one stream joins in the region. A frame
    /// that gives another event waits for the next call, with the rest of the packet, in a view. A
    /// packet with a frame whose data or state finds no room is not received, but the engine takes
    /// its other frames. The data in order among them can be all that the peer needs to go on.
    fn frames(
        &mut self,
        work: &mut Work,
        mut reading: Reading,
        mut payload: Payload<'_>,
    ) -> Result<Option<Event>, Failure> {
        let server = matches!(self.end, End::Server { .. });
        let level = Level::of(reading.kind);
        let (early, handshake_level) = (reading.kind == PacketKind::ZeroRtt, level != Level::Data);
        loop {
            let bytes = payload.bytes().get(reading.at..).unwrap_or_default();
            if bytes.is_empty() {
                if reading.refused {
                    self.refused = self.refused.saturating_add(1);
                } else if !reading.accepted && !self.spaces[level as usize].discarded {
                    let ranges = &mut self.spaces[level as usize].ranges;
                    // The handshake waits for no ACK (RFC 9000, section 13.2.1).
                    let wait = if handshake_level { Duration::ZERO } else { ACK_WAIT };
                    let wait = reading.eliciting.then_some(wait);
                    ranges.accept(reading.number, reading.received_at, wait, reading.ecn);
                    // The peer moved: its newest packet that is not a probe came on another path.
                    // A probe with a higher number can arrive before it (RFC 9000, section 9.3).
                    if level == Level::Data
                        && !reading.probing
                        && self.non_probing.is_none_or(|largest| reading.number > largest)
                    {
                        self.non_probing = Some(reading.number);
                        if server && reading.path != self.paths.active.addresses {
                            if self.to_preferred(reading.path) {
                                self.preferred_packet(reading.path, reading.received_at)?;
                            } else {
                                self.moved(reading.path, reading.received_at)?;
                            }
                        }
                    }
                    if let Some(at) = reading.first_datagram {
                        reading.at = at;
                        reading.accepted = true;
                        continue;
                    }
                }
                return Ok(None);
            }
            if work.reached(&self.limits.turn) {
                self.more = true;
                return Ok(self.keep(reading, payload));
            }
            let start = reading.at;
            let (frame, len) =
                Frame::parse(bytes).map_err(|error| Failure::transport(error.code, error.frame_type, VIOLATION))?;
            if !payload.takes(&frame) {
                return Ok(self.keep(reading, payload));
            }
            reading.at += len;
            work.add(0, 1);
            if early && !frame.permitted(reading.kind) {
                return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 0, VIOLATION));
            }
            // The data of a STREAM or DATAGRAM frame is the end of its frame.
            let data = |data: &[u8]| reading.at - data.len()..reading.at;
            if reading.accepted && !matches!(frame, Frame::Datagram { .. }) {
                continue;
            }
            reading.eliciting |= !matches!(
                frame,
                Frame::Padding { .. } | Frame::Ack(_) | Frame::ConnectionClose { .. }
            );
            reading.probing &= matches!(
                frame,
                Frame::Padding { .. }
                    | Frame::PathChallenge { .. }
                    | Frame::PathResponse { .. }
                    | Frame::NewConnectionId { .. }
            );
            let taken = match frame {
                Frame::Padding { .. } | Frame::Ping => Ok(None),
                Frame::Ack(ack) => {
                    if !self.acknowledge(level, &ack, reading.received_at, work)? {
                        // A limit of the turn stopped the walk of the frame: the next turn reads
                        // the frame again, and the walk goes on.
                        reading.at = start;
                        self.more = true;
                        return Ok(self.keep(reading, payload));
                    }
                    Ok(None)
                }
                Frame::Crypto { offset, data } => {
                    let taken = self.crypto(level, offset, data, work)?;
                    taken.then_some(None).ok_or(Stop::Refused(Refused::Budget))
                }
                // A close of the application is only in 1-RTT packets (RFC 9000, section 12.4).
                Frame::ConnectionClose { frame_type: None, .. } if handshake_level => {
                    return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 0x1d, VIOLATION));
                }
                Frame::ConnectionClose { code, frame_type, .. } => {
                    let close = match frame_type {
                        Some(frame_type) => PeerClose::Transport {
                            code: ErrorCode(code),
                            frame_type,
                        },
                        None => PeerClose::Application(code),
                    };
                    self.peer_close = Some(close);
                    self.end_with(close.outcome(), None, reading.received_at);
                    return Ok(None);
                }
                Frame::HandshakeDone if !server && !handshake_level => {
                    self.confirm();
                    self.prefer(reading.received_at)?;
                    Ok(None)
                }
                Frame::HandshakeDone => {
                    return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 0x1e, VIOLATION));
                }
                Frame::NewToken { token } => {
                    if server || handshake_level {
                        return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 7, VIOLATION));
                    }
                    if token.len() <= CLIENT_TOKEN_MAX
                        && let Ok(token) = self.copy_token(token)
                    {
                        self.future_token = Some(token);
                    }
                    Ok(None)
                }
                // Only PADDING, PING, ACK, CRYPTO, and CONNECTION_CLOSE are in Initial and
                // Handshake packets (RFC 9000, section 12.4).
                _ if handshake_level => {
                    return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 0, VIOLATION));
                }
                Frame::Stream {
                    stream,
                    offset,
                    data: bytes,
                    fin,
                } => {
                    let data = data(bytes);
                    self.streams
                        .stream_in(stream, Segment { offset, fin, early }, bytes)
                        .map(|fresh| payload.fresh(data, fresh?))
                }
                Frame::ResetStream {
                    stream,
                    code,
                    final_size,
                } => self.streams.reset_in(stream, code, final_size).map(|()| None),
                Frame::StopSending { stream, code } => self.streams.stop_in(stream, code).map(|()| None),
                Frame::MaxData { max } => {
                    self.streams.max_data_in(max);
                    Ok(None)
                }
                Frame::MaxStreamData { stream, max } => self.streams.max_stream_data_in(stream, max).map(|()| None),
                Frame::MaxStreams { direction, max } => {
                    self.streams.max_streams_in(direction, max);
                    Ok(None)
                }
                Frame::StreamDataBlocked { stream, .. } => self.streams.blocked_in(stream).map(|()| None),
                Frame::Datagram { data: bytes } => self.streams.unreliable_in(len).map(|()| {
                    if let Payload::View(view) = &payload
                        && reading.accepted
                    {
                        return view.view(data(bytes)).map(Event::Unreliable);
                    }
                    // The event of an unreliable datagram has no mark of early data, so an early
                    // one drops.
                    if !early {
                        reading.first_datagram.get_or_insert(start);
                    }
                    None
                }),
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    id,
                    reset_token,
                } => {
                    let id = Id {
                        sequence,
                        id,
                        reset: Some(reset_token),
                    };
                    let active = self.paths.active.remote_cid;
                    let had_spare = self.spare().is_some();
                    let kept = self
                        .ids
                        .receive(id, retire_prior_to, active)
                        .map_err(|code| Failure::transport(code, 0x18, VIOLATION))?;
                    // A path keeps its connection ID while the peer did not retire it. Else it
                    // takes one that no path uses, when the peer gave one (RFC 9000, section 9.5).
                    if kept != active {
                        self.paths.active.remote_cid = self.spare().map_or(kept, |spare| spare.id);
                    }
                    let left = self.paths.validation.as_ref();
                    let fallback = left.map(|validation| validation.fallback.addresses);
                    if let Some(cid) = fallback.and_then(|path| self.cid_for(path))
                        && let Some(validation) = &mut self.paths.validation
                    {
                        validation.fallback.remote_cid = cid;
                    }
                    let movable = !server && self.confirmed && !had_spare && self.spare().is_some();
                    Ok(movable.then_some(Event::SpareId))
                }
                Frame::RetireConnectionId { sequence } => {
                    if self.local_cid.as_bytes().is_empty() {
                        return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 0x19, VIOLATION));
                    }
                    if self
                        .ids
                        .retire_local(sequence, reading.destination)
                        .map_err(|code| Failure::transport(code, 0x19, VIOLATION))?
                    {
                        self.issue_id()?;
                        if !self.ids.issues(self.local_cid) {
                            self.local_cid = reading.destination;
                        }
                    }
                    Ok(None)
                }
                Frame::PathChallenge { data } => {
                    let active = &self.paths.active;
                    let on_active = reading.path == active.addresses;
                    let fallback = self.paths.validation.as_ref().map(|validation| &validation.fallback);
                    let validated = if on_active {
                        active.amplification_credit.is_none()
                    } else {
                        fallback.is_some_and(|fallback| fallback.addresses == reading.path)
                    };
                    self.answers[usize::from(!on_active)] = Some(Answer {
                        path: reading.path,
                        data,
                        validated,
                    });
                    // A server asks the path from its preferred address in its answer there
                    // (RFC 9000, section 9.6.2).
                    if self.to_preferred(reading.path) {
                        self.probe_preferred(reading.path, Wait::Both, reading.received_at)?;
                    }
                    // The answer on the active path goes in a packet that is not a probe, so a
                    // peer that did not move brings the connection back (RFC 9000, section 9.3.3).
                    self.ping |= on_active;
                    Ok(None)
                }
                Frame::PathResponse { data } => {
                    self.responded(data, reading.received_at)?;
                    Ok(None)
                }
                // The credit of the peer follows the consumer of this end: these frames change
                // nothing.
                Frame::DataBlocked { .. } | Frame::StreamsBlocked { .. } => Ok(None),
                Frame::ChannelFinalSize { channel, final_size } => {
                    self.channels.final_in(channel, final_size).map(|()| None)
                }
                Frame::ChannelReset { channel, outcome } => self.channels.reset_in(channel, outcome),
                Frame::ChannelReadPoint { channel, offset } => self.channels.read_in(channel, offset).map(|()| None),
            };
            match taken {
                Ok(None) => {}
                Ok(Some(event)) => {
                    self.keep(reading, payload);
                    return Ok(Some(event));
                }
                Err(Stop::Violation(code, frame_type)) => {
                    return Err(Failure::transport(code, frame_type, VIOLATION));
                }
                Err(Stop::Refused(_)) => reading.refused = true,
            }
        }
    }

    /// Takes the CRYPTO data of a frame of `level`. Data at a level below the one that rustls
    /// reads must not pass the data that arrived there (RFC 9001, section 4.1.3). Gives `false` when
    /// the budget has no room for handshake data. With no room after the handshake, this end drops
    /// the frame and each later one: they carry only session tickets (RFC 9000, section 7.5).
    fn crypto(&mut self, level: Level, offset: u64, data: &[u8], work: &mut Work) -> Result<bool, Failure> {
        let end = offset.saturating_add(data.len() as u64);
        // A peer that sends its handshake data again did not get the data that this end sent after it.
        if level != Level::Data && !data.is_empty() && end <= self.spaces[level as usize].receive.consumed() {
            self.hurry(level, work);
        }
        let space = &mut self.spaces[level as usize];
        if (level as usize) < (self.read as usize) && end > space.received {
            return Err(Failure::transport(ErrorCode::PROTOCOL_VIOLATION, 0x06, VIOLATION));
        }
        match space.receive.insert(offset, data) {
            Ok(()) => space.received = space.received.max(end),
            Err(Refused::Bound) => {
                return Err(Failure::transport(
                    ErrorCode::CRYPTO_BUFFER_EXCEEDED,
                    0x06,
                    Error::new(
                        Kind::Overload,
                        "the CRYPTO data of the peer passed the buffer bound of its level",
                    ),
                ));
            }
            Err(Refused::Budget) if level == Level::Data => space.receive = crypto::Receive::closed(&self.budget),
            Err(Refused::Budget) => return Ok(false),
        }
        Ok(true)
    }

    /// Confirms the handshake: the handshake keys and the handshake deadline go.
    pub(super) fn confirm(&mut self) {
        if self.confirmed {
            return;
        }
        self.confirmed = true;
        self.handshake_deadline = None;
        self.discard(Level::Handshake);
    }

    pub(super) fn discard(&mut self, level: Level) {
        if level == Level::Initial {
            self.initial_token = None;
        }
        let space = &mut self.spaces[level as usize];
        space.history.discard(&mut self.paths, |_| true);
        self.paths.active.backoff = 0;
        let refunded = self.output.refund(space.send.bytes());
        assert!(refunded.is_ok(), "the output charge holds each CRYPTO message");
        space.discard(&self.budget, self.window);
    }

    /// The longest time that the peer delays an acknowledgement, after the handshake is confirmed.
    pub(super) fn ack_delay_max(&self) -> Duration {
        self.peer
            .filter(|_| self.confirmed)
            .map_or(Duration::ZERO, |peer| peer.ack_delay_max)
    }

    /// The probe timeout of the data space, including the peer's maximum ACK delay.
    pub(super) fn pto(&self) -> Duration {
        self.paths.active.pto(self.ack_delay_max())
    }
}
