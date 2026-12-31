//! The calls that send: `transmit` and `transmit_ecn`, the batches for segmentation offload,
//! and the building and the sealing of each packet.

use super::*;

impl Connection {
    /// Builds a batch of at most `segments` unmarked datagrams at the start of `out`. Gives the
    /// batch, or `None` when no datagram can leave now. Call it until it gives `None`. A host with
    /// no segmentation offload asks for one segment. Each datagram has at most
    /// [`Limits::datagram_bytes_max`] bytes. A client Initial or an ack-eliciting server Initial
    /// needs at least 1,200. A batch holds what the window and the pacer allow now: about 1 ms of
    /// the rate of the path, or the initial window after a silence. It also ends where `out` has no
    /// room for one more datagram.
    ///
    /// Refuses with [`Kind::Misuse`] when `out` has fewer bytes than
    /// [`Limits::datagram_bytes_max`].
    pub fn transmit(
        &mut self,
        out: &mut [u8],
        segments: NonZeroUsize,
        now: Instant,
    ) -> Result<Option<Transmission>, Error> {
        self.transmit_mark(out, segments.get(), now, Ecn::NotEct)
    }

    /// Builds a batch for a host that can set its IP ECN codepoint. Apply the returned mark to
    /// each datagram of the batch. Supply the received mark with [`Datagrams::with_ecn`]. A host
    /// without send metadata uses [`transmit`](Self::transmit). After `None`, call
    /// [`drive`](Self::drive) to get the next deadline.
    pub fn transmit_ecn(
        &mut self,
        out: &mut [u8],
        segments: NonZeroUsize,
        now: Instant,
    ) -> Result<Option<Transmission>, Error> {
        self.check_clock(now)?;
        let (ecn, marks) = self.paths.active.mark(now);
        let sent = self.transmit_mark(out, segments.get().min(marks), now, ecn)?;
        if let Some(sent) = sent {
            let datagrams = sent.len.div_ceil(sent.segment_bytes);
            self.paths.active.marked(sent.ecn, datagrams, now);
        }
        Ok(sent)
    }

    fn transmit_mark(
        &mut self,
        out: &mut [u8],
        segments: usize,
        now: Instant,
        mark: Ecn,
    ) -> Result<Option<Transmission>, Error> {
        self.check_clock(now)?;
        if out.len() < self.limits.datagram_bytes_max {
            return Err(Error::new(
                Kind::Misuse,
                "a QUIC datagram needs an output of the bytes of its limit",
            ));
        }
        if self.outcome.is_some() {
            return Ok(None);
        }
        self.worked = false;
        let send = SendAt {
            now,
            mark,
            admitted: false,
            batched: false,
        };
        if self.ending.is_none() {
            self.fit();
            match self.build(out, segments, send) {
                Ok(sent) => return Ok(self.counted(sent, out, now)),
                Err(failure) => self.fail(failure, now),
            }
        }
        let sent = self.closing(out, send);
        Ok(self.counted(sent, out, now))
    }

    /// Counts the datagrams of `sent`, at the start of `out`, in the traffic of the connection,
    /// and captures each one.
    fn counted(&mut self, sent: Option<Transmission>, out: &[u8], now: Instant) -> Option<Transmission> {
        if let Some(sent) = sent {
            let traffic = &mut self.traffic;
            let datagrams = sent.len.div_ceil(sent.segment_bytes) as u64;
            traffic.sent_datagrams = traffic.sent_datagrams.saturating_add(datagrams);
            traffic.sent_bytes = traffic.sent_bytes.saturating_add(sent.len as u64);
            if let Some(capture) = &self.capture {
                for bytes in out[..sent.len].chunks(sent.segment_bytes) {
                    capture.datagram(
                        now,
                        &Datagram {
                            from: sent.path.local,
                            to: sent.path.peer,
                            ecn: sent.ecn,
                            bytes,
                        },
                    );
                }
            }
        }
        sent
    }

    /// Builds the next batch of a live connection, of at most `segments` datagrams. The answer to a
    /// probe of another path, and then a probe of the datagram size, go alone. Then the datagrams
    /// of the packets that wait follow each other: each one except the last has the datagram size
    /// of the active path. The challenge of another path goes last: in a full queue, it then takes
    /// no place before the first datagram to a new address.
    fn build(&mut self, out: &mut [u8], segments: usize, send: SendAt) -> Result<Option<Transmission>, Failure> {
        if let Some(answer) = self.answer_off_path(out, send)? {
            return Ok(Some(answer));
        }
        let (path, ecn) = (self.paths.active.addresses, send.mark);
        if let Some(len) = self.size_probe(out, send)? {
            return Ok(Some(Transmission::one(len, ecn, path)));
        }
        let segment = self.room();
        let mut at = 0;
        for _ in 0..if self.alone() { 1 } else { segments } {
            let Some(rest) = out.get_mut(at..at + segment) else {
                break;
            };
            let batched = at > 0;
            let Some(len) = self.next(rest, SendAt { batched, ..send })? else {
                break;
            };
            at += len;
            if len < segment {
                break;
            }
        }
        if at == 0 {
            return self.ask_off_path(out, send);
        }
        Ok(Some(Transmission {
            len: at,
            segment_bytes: at.min(segment),
            ecn,
            path,
        }))
    }

    /// Builds one datagram of the packets that wait into `out`, and charges it to the active path.
    fn next(&mut self, out: &mut [u8], send: SendAt) -> Result<Option<usize>, Failure> {
        let room = self.room().min(out.len());
        let pad = self.spaces[0].keys.is_some() && (self.spaces[0].probe > 0 || self.has_data(Level::Initial));
        if self.paths.active.amplification_credit.is_some() && (room == 0 || (pad && room < DATAGRAM_MIN)) {
            self.amplification_blocked();
            return Ok(None);
        }
        let Some(len) = self.datagram(&mut out[..room], send)? else {
            let active = &self.paths.active;
            if room < DATAGRAM_MIN && active.pacing_wait.is_none() && active.room() >= room as u64 {
                self.amplification_blocked();
            }
            return Ok(None);
        };
        self.paths.active.charge(len as u64);
        Ok(Some(len))
    }

    /// The bytes of the next datagram to the active path: its datagram size, and what the
    /// amplification limit leaves. After a probe timeout, at most 1,200 bytes, so a path that now
    /// drops larger datagrams still carries the probe.
    fn room(&self) -> usize {
        let path = &self.paths.active;
        let size = if self.probing() { DATAGRAM_MIN } else { path.mtu.size() };
        path.amplification_credit
            .map_or(size, |credit| size.min(usize::try_from(credit).unwrap_or(usize::MAX)))
    }

    /// Whether a probe of a timeout waits.
    fn probing(&self) -> bool {
        self.spaces.iter().any(|space| space.probe > 0)
    }

    /// Whether each datagram goes alone: on a path that loses segmented sends, and where such a loss
    /// would cost a probe timeout, which is a probe or the handshake of a client.
    fn alone(&self) -> bool {
        self.paths.active.segmentation == Segmentation::Failed
            || self.probing()
            || (!self.confirmed && matches!(self.end, End::Client { .. }))
    }

    fn amplification_blocked(&mut self) {
        let pending = self.ending.is_some() || Level::ALL.into_iter().any(|level| self.wants(level, true));
        let path = &mut self.paths.active;
        if pending && !path.amplification_blocked {
            path.amplification_blocked = true;
            path.amplification_rounds = path.amplification_rounds.saturating_add(1);
        }
    }

    /// The bytes of the largest datagram that this end sends now: the datagram size of the
    /// active path.
    pub(super) fn datagram_bytes(&self) -> usize {
        self.paths.active.mtu.size()
    }

    /// The top of the search for the datagram size of a path: the limit of this end, and the
    /// limit of the peer.
    pub(super) fn datagram_top(&self) -> usize {
        let peer = self.peer.map_or(usize::MAX, |peer| {
            usize::try_from(peer.udp_payload_bytes_max).unwrap_or(usize::MAX)
        });
        self.limits.datagram_bytes_max.min(peer)
    }

    /// Whether a PATH_RESPONSE or a PATH_CHALLENGE frame waits for the active path.
    pub(super) fn path_frames(&self) -> bool {
        let active = self.paths.active.addresses;
        self.answers.iter().flatten().any(|answer| answer.path == active)
            || self.paths.validation.as_ref().is_some_and(|validation| validation.send)
    }

    /// Whether an ack-eliciting frame waits at this level.
    pub(super) fn has_data(&self, level: Level) -> bool {
        let space = &self.spaces[level as usize];
        space.send.pending()
            || !space.retry.is_empty()
            || (level == Level::Data
                && (self.handshake_done
                    || self.pings()
                    || self.path_frames()
                    || self.ids.pending()
                    || self.channels.pending()
                    || self.streams.pending()))
    }

    /// Whether a PING frame goes in the next packet of the data space: it waits for a 1-RTT packet.
    const fn pings(&self) -> bool {
        self.ping && self.one_rtt.is_some()
    }

    fn wants(&self, level: Level, admitted: bool) -> bool {
        let space = &self.spaces[level as usize];
        self.sealing(level).is_some() && (space.ranges.due || space.probe > 0 || (self.has_data(level) && admitted))
    }

    /// Whether the store has a slot for a packet of `level`. No probe timeout finds the loss of a
    /// packet that elicits no ACK, or of a 1-RTT packet before the handshake is confirmed. Such a
    /// packet leaves the last slot free, so a full store always gets a slot back.
    fn place(&mut self, level: Level, eliciting: bool) -> bool {
        let found = (eliciting || self.spaces[level as usize].history.pto_start().is_some())
            && (level != Level::Data || self.confirmed);
        self.paths.place(usize::from(!found))
    }

    /// Builds a datagram of the packets that wait, at most one for each level. A packet with data
    /// waits for a slot in the store of sent packets: the next ACK gives one, or the budget does.
    fn datagram(&mut self, out: &mut [u8], send: SendAt) -> Result<Option<usize>, Failure> {
        let now = send.now;
        // Only an ACK settles a bare ACK, so bare ACKs that waited one probe timeout send a PING,
        // which brings one (RFC 9000, section 13.2.4).
        if self.one_rtt.is_some() && self.spaces[Level::Data as usize].history.stale(&self.paths, now) {
            self.ping = true;
        }
        let data = Level::ALL
            .into_iter()
            .any(|level| self.has_data(level) && self.place(level, true));
        let path = &mut self.paths.active;
        let admitted = data && path.paced(out.len() as u64, now)?;
        path.limited(now, data || self.sides.waiting() || path.room() < out.len() as u64);
        let send = SendAt { admitted, ..send };
        let wanted = Level::ALL.map(|level| self.wants(level, admitted));
        let Some(last) = wanted.iter().rposition(|&wanted| wanted) else {
            return Ok(None);
        };
        let initial = wanted[0]
            && (matches!(self.end, End::Client { .. }) || self.has_data(Level::Initial) || self.spaces[0].probe > 0);
        let probes = self.paths.active.probes;
        let mut at = 0;
        let mut handshake_sent = false;
        for level in Level::ALL {
            if !wanted[level as usize] {
                continue;
            }
            let pad = initial.then_some((DATAGRAM_MIN.saturating_sub(at), Level::ALL[last]));
            let Some(len) = self.packet_out(level, &mut out[at..], pad, None, send)? else {
                break;
            };
            at += len;
            handshake_sent |= level == Level::Handshake;
        }
        if at == 0 {
            return Ok(None);
        }
        // A client drops its Initial keys when it first sends a Handshake packet (RFC 9001,
        // section 4.9.1).
        if handshake_sent && matches!(self.end, End::Client { .. }) && !self.spaces[0].discarded {
            self.discard(Level::Initial);
        }
        if self.paths.active.probes > probes {
            self.probed();
        }
        Ok(Some(at))
    }

    /// Builds the datagram of a closing end when a copy of its CONNECTION_CLOSE frame is due, with
    /// the frame in each level that has keys (RFC 9000, section 10.2.1). Each copy after the first
    /// one is the same protected datagram, so the copies use no packet key. An end with no closing
    /// period ends when its frame is out.
    fn closing(&mut self, out: &mut [u8], send: SendAt) -> Option<Transmission> {
        let ending = self.ending?;
        let close = ending.close.filter(|_| ending.send)?;
        let room = self.room();
        let len = if let Some((sealed, len)) = ending.sealed {
            if room < len {
                self.amplification_blocked();
                return None;
            }
            out[..len].copy_from_slice(&sealed[..len]);
            len
        } else {
            let keyed = Level::ALL.map(|level| self.keys(level).is_some());
            // A datagram with an Initial packet has 1,200 bytes, so the frame waits for that credit.
            if room < if keyed[0] { DATAGRAM_MIN } else { 1 } {
                self.amplification_blocked();
                return None;
            }
            let last = keyed.iter().rposition(|&keyed| keyed);
            let mut at = 0;
            for level in Level::ALL {
                if !keyed[level as usize] {
                    continue;
                }
                let pad = last
                    .filter(|_| keyed[0])
                    .map(|i| (DATAGRAM_MIN.saturating_sub(at), Level::ALL[i]));
                // The frame goes in one datagram with each level, or it waits: for the credit of
                // that datagram, and at most to the deadline.
                let Ok(Some(len)) = self.packet_out(level, &mut out[at..room], pad, Some(close), send) else {
                    if self.paths.active.amplification_credit.is_some() {
                        self.amplification_blocked();
                    }
                    return None;
                };
                at += len;
            }
            at
        };
        if let Some(ending) = &mut self.ending {
            ending.send = false;
            let mut sealed = [0; CLOSE_BYTES_MAX];
            if ending.sealed.is_none()
                && len > 0
                && let Some(copy) = sealed.get_mut(..len)
            {
                copy.copy_from_slice(&out[..len]);
                ending.sealed = Some((sealed, len));
            }
        }
        if ending.until.is_none() {
            self.ending = None;
            self.outcome = Some(ending.outcome);
        }
        let path = &mut self.paths.active;
        path.charge(len as u64);
        (len > 0).then_some(Transmission::one(len, send.mark, path.addresses))
    }

    /// The number of the next packet of `level`, and the bytes of its encoding.
    fn number(&self, level: Level) -> Result<(u64, usize), Failure> {
        let space = &self.spaces[level as usize];
        let number = space.next;
        let number_len = packet::number_len(number, space.history.largest)
            .filter(|_| number <= VARINT_MAX)
            .ok_or(Failure::local(Error::new(
                Kind::Overload,
                "the packet numbers of a QUIC space passed their limit",
            )))?;
        Ok((
            number,
            if level == Level::Data {
                number_len.max(packet::number_len(self.window - 1, None).unwrap_or(4))
            } else {
                number_len
            },
        ))
    }

    /// The keys of `level`, of this end and of the peer, when the level has them.
    pub(super) fn keys(&self, level: Level) -> Option<(&DirectionalKeys, &DirectionalKeys)> {
        let space = &self.spaces[level as usize];
        match level {
            Level::Data => self.one_rtt.as_ref().map(|keys| (&keys.local, &keys.remote)),
            _ => space.keys.as_ref().map(|keys| (&keys.local, &keys.remote)),
        }
    }

    /// The keys that seal the packets of `level`, when the level has them. A client seals the data
    /// space with its 0-RTT keys until its 1-RTT keys come.
    pub(super) fn sealing(&self, level: Level) -> Option<&DirectionalKeys> {
        match (&self.end, level) {
            (End::Client { early: Some(early), .. }, Level::Data) => Some(&early.keys),
            _ => self.keys(level).map(|(local, _)| local),
        }
    }

    /// The kind of the packets that this end sends at `level` now.
    fn kind(&self, level: Level) -> PacketKind {
        match self.end {
            End::Client { early: Some(_), .. } if level == Level::Data => PacketKind::ZeroRtt,
            _ => level.kind(),
        }
    }

    /// The packets that the sealing keys of `level` sealed, and the most that they seal: for 1-RTT
    /// keys the limit of [`OneRtt`], and for each other key the confidentiality limit of its suite
    /// (RFC 9001, section 6.6).
    fn key_use(&self, level: Level) -> Option<(u64, u64)> {
        let sealed = match (&self.end, &self.one_rtt, level) {
            (
                End::Client {
                    early: Some(_),
                    early_sent,
                    ..
                },
                _,
                Level::Data,
            ) => *early_sent,
            (_, Some(keys), Level::Data) => return Some((keys.sealed, keys.limit)),
            _ => self.spaces[level as usize].sealed,
        };
        Some((sealed, self.sealing(level)?.packet.confidentiality_limit()))
    }

    /// Seals the packet of `builder`, which has the number `number` of `level`. Gives its bytes.
    /// Refuses a packet past the limit of its key: this end then sends no packet more with it
    /// (RFC 9001, section 6.6).
    fn seal(
        &mut self,
        level: Level,
        builder: Builder<'_>,
        (number, dcid): (u64, ConnectionId),
        now: Instant,
    ) -> Result<usize, Failure> {
        if self.key_use(level).is_some_and(|(sealed, limit)| sealed >= limit) {
            return Err(Failure::transport(
                ErrorCode::AEAD_LIMIT_REACHED,
                0,
                Error::new(Kind::Overload, "the QUIC packet key sealed each packet of its limit"),
            ));
        }
        let keys = self
            .sealing(level)
            .ok_or(Error::new(Kind::Unsupported, "a QUIC level has no keys for its packet"))?;
        let kind = self.kind(level);
        if let Some(trace) = &self.qlog {
            trace.packet(
                now,
                true,
                &qlog::Packet {
                    header: qlog::Header {
                        kind,
                        number,
                        dcid,
                        scid: (kind != PacketKind::OneRtt).then_some(self.initial_local),
                    },
                    length: builder.sealed_bytes(),
                    payload: builder.payload(),
                    ack_delay_exponent: ACK_DELAY_EXPONENT_DEFAULT,
                },
            );
        }
        let len = builder.seal(keys).map_err(|_| {
            Failure::local(Error::new(
                Kind::Unsupported,
                "the packet key refused to seal a QUIC packet",
            ))
        })?;
        let space = &mut self.spaces[level as usize];
        space.next = number + 1;
        match (&mut self.end, &mut self.one_rtt, level) {
            (
                End::Client {
                    early: Some(_),
                    early_sent,
                    ..
                },
                _,
                Level::Data,
            ) => *early_sent += 1,
            (_, Some(keys), Level::Data) => {
                keys.sealed += 1;
                keys.first_sent.get_or_insert(number);
            }
            _ => space.sealed += 1,
        }
        Ok(len)
    }

    /// Builds a datagram with one 1-RTT packet: `frames`, to the address `peer` with the connection
    /// ID `dcid`. An output of 1,200 bytes or more gives a datagram of its size, with padding. A
    /// smaller output gives a datagram with no padding. A datagram with a frame of the paths has
    /// 1,200 bytes or no expansion (RFC 9000, sections 8.2.1 and 8.2.2). With `record`, the packet
    /// counts on the active path, and the record of each frame tells its delivery or its loss.
    /// Else the packet goes to another path, and no delivery state of the active path follows it.
    fn single(
        &mut self,
        out: &mut [u8],
        (peer, dcid): (SocketAddr, ConnectionId),
        frames: &[Frame<'_>],
        record: Option<Record>,
        SendAt { now, mark, .. }: SendAt,
    ) -> Result<Option<usize>, Failure> {
        let (number, number_len) = self.number(Level::Data)?;
        self.key_limit(Level::Data, now)?;
        let header = Outgoing::OneRtt {
            dcid: &dcid,
            spin: false,
            key_phase: self.one_rtt.as_ref().is_some_and(|keys| keys.phase),
        };
        let size = if out.len() < DATAGRAM_MIN { 0 } else { out.len() };
        let Ok(builder) = Builder::new(V1, out, header, number, number_len) else {
            return Ok(None);
        };
        let mut output = Output::new(builder, &self.budget);
        let written = frames.iter().try_for_each(|frame| match record {
            Some(record) => output.track(frame, record),
            None => output.builder.frame(frame),
        });
        if written.is_err() || output.builder.pad_to(size).is_err() {
            return Ok(None);
        }
        let Output { builder, records, .. } = output;
        let len = self.seal(Level::Data, builder, (number, dcid), now)?;
        self.ids.sent_to(peer, dcid);
        if record.is_none() {
            return Ok(Some(len));
        }
        let space = &mut self.spaces[Level::Data as usize];
        space.history.ect_sent += u64::from(mark == Ecn::Ect0);
        space.history.insert(
            &mut self.paths,
            Sent {
                mark,
                number,
                time: now,
                bytes: recovery::datagram(len).map_err(Failure::local)?,
                eliciting: true,
                records,
                batched: false,
            },
        );
        Ok(Some(len))
    }

    /// Builds the PATH_RESPONSE for a path that the peer probes and that does not carry the
    /// connection (RFC 9000, section 8.2.2). The datagram has 1,200 bytes. When the credit of a
    /// path with no validation does not allow them, the answer has no padding. The answer takes
    /// its bytes from that credit. A path that the peer gave no connection ID for gets no
    /// datagram. An answer on a path that this end validates also carries its next challenge
    /// there.
    fn answer_off_path(&mut self, out: &mut [u8], send: SendAt) -> Result<Option<Transmission>, Failure> {
        let active = self.paths.active.addresses;
        let mut answers = self.answers.iter_mut();
        let Some(answer) = answers.find_map(|slot| slot.take_if(|answer| answer.path != active)) else {
            return Ok(None);
        };
        let Some(dcid) = self.cid_for(answer.path) else {
            return Ok(None);
        };
        let room = if answer.validated {
            DATAGRAM_MIN
        } else {
            self.paths.off_path_room(answer.path)
        };
        // So the first datagram of a server from its preferred address also asks the path
        // (RFC 9000, section 9.6.2). A challenge needs 1,200 bytes (RFC 9000, section 8.2.1).
        let probe = self.paths.probe.as_ref().filter(|probe| probe.path == answer.path);
        let ask = room >= DATAGRAM_MIN && probe.is_some_and(|probe| probe.due(send.now));
        let asked = ask.then(|| challenge(self.stream.as_ref(), self.random)).transpose()?;
        let response = Frame::PathResponse { data: answer.data };
        let frames: &[Frame<'_>] = match asked {
            Some(data) => &[response, Frame::PathChallenge { data }],
            None => &[response],
        };
        let sent = self.single(&mut out[..room], (answer.path.peer, dcid), frames, None, send)?;
        if let Some(len) = sent.filter(|_| !answer.validated) {
            self.paths.off_path_sent(answer.path, len as u64);
        }
        if let Some(data) = asked.filter(|_| sent.is_some()) {
            let next = after(send.now, self.pto().max(PTO_INITIAL))?;
            if let Some(probe) = &mut self.paths.probe {
                probe.sent(data, next);
            }
        }
        Ok(sent.map(|len| Transmission::one(len, Ecn::NotEct, answer.path)))
    }

    /// Builds the PATH_CHALLENGE for a path that does not carry the connection: one for the path
    /// that the peer left, in a datagram of 1,200 bytes (RFC 9000, section 9.3.3), or the next
    /// one for a preferred address.
    fn ask_off_path(&mut self, out: &mut [u8], send: SendAt) -> Result<Option<Transmission>, Failure> {
        let left = self.paths.validation.as_ref().filter(|validation| validation.left);
        if let Some(path) = left.map(|validation| validation.fallback.addresses)
            && let Some(dcid) = self.cid_for(path)
            && let Some(validation) = &mut self.paths.validation
        {
            validation.left = false;
            let frame = Frame::PathChallenge {
                data: challenge(self.stream.as_ref(), self.random)?,
            };
            let sent = self.single(&mut out[..DATAGRAM_MIN], (path.peer, dcid), &[frame], None, send)?;
            return Ok(sent.map(|len| Transmission::one(len, Ecn::NotEct, path)));
        }
        self.preferred_challenge(out, send)
    }

    /// Builds the PATH_CHALLENGE frame of the validation of a preferred address when its time
    /// came, in a datagram of 1,200 bytes (RFC 9000, section 8.2.1). The next one follows one
    /// probe timeout later, and at least one initial probe timeout later. A server sends to an
    /// address with no validation only what the credit of that address allows: with less than
    /// 1,200 bytes, the challenge waits for its next time.
    fn preferred_challenge(&mut self, out: &mut [u8], send: SendAt) -> Result<Option<Transmission>, Failure> {
        let Some(probe) = self.paths.probe.as_ref().filter(|probe| probe.due(send.now)) else {
            return Ok(None);
        };
        let (path, dcid) = (probe.path, probe.remote_cid);
        // A probe of a path goes no more often than an Initial packet (RFC 9000, section 8.2.1).
        let next = after(send.now, self.pto().max(PTO_INITIAL))?;
        let active = &self.paths.active;
        let validated = matches!(self.end, End::Client { .. })
            || (path.peer == active.addresses.peer && active.amplification_credit.is_none());
        if !validated && self.paths.off_path_room(path) < DATAGRAM_MIN {
            if let Some(probe) = &mut self.paths.probe {
                probe.next = next;
            }
            return Ok(None);
        }
        let data = challenge(self.stream.as_ref(), self.random)?;
        let frame = Frame::PathChallenge { data };
        let sent = self.single(&mut out[..DATAGRAM_MIN], (path.peer, dcid), &[frame], None, send)?;
        if let Some(len) = sent {
            if !validated {
                self.paths.off_path_sent(path, len as u64);
            }
            if let Some(probe) = &mut self.paths.probe {
                probe.sent(data, next);
            }
        }
        Ok(sent.map(|len| Transmission::one(len, Ecn::NotEct, path)))
    }

    /// Builds a probe of the next datagram size of the active path: a PING frame and its padding
    /// (RFC 8899, and RFC 9000, section 14.4). The probe counts in the window. Only a validated
    /// path of a confirmed connection searches.
    fn size_probe(&mut self, out: &mut [u8], send: SendAt) -> Result<Option<usize>, Failure> {
        let searches = self.confirmed && self.paths.validation.is_none();
        let path = &mut self.paths.active;
        let Some(size) = path
            .mtu
            .next()
            .filter(|_| searches && path.amplification_credit.is_none())
        else {
            return Ok(None);
        };
        let to = (path.addresses.peer, path.remote_cid);
        if !path.paced(size as u64, send.now)? || !self.place(Level::Data, true) {
            return Ok(None);
        }
        let sent = self.single(&mut out[..size], to, &[Frame::Ping], Some(Record::Mtu(size)), send)?;
        if sent.is_some() {
            self.paths.active.mtu.sent(size);
        }
        Ok(sent)
    }

    /// Builds one packet of `level` at the start of `out`: a CONNECTION_CLOSE frame for `close`,
    /// or the HANDSHAKE_DONE and CRYPTO frames and the frames of the streams that wait. Pads it
    /// to `pad` bytes. Gives its length, or `None` when `out` has no room for a packet with a
    /// frame.
    fn packet_out(
        &mut self,
        level: Level,
        out: &mut [u8],
        mut pad: Option<(usize, Level)>,
        close: Option<Close>,
        SendAt {
            now,
            mark,
            admitted,
            batched,
        }: SendAt,
    ) -> Result<Option<usize>, Failure> {
        let (number, number_len) = self.number(level)?;
        let admitted = close.is_none()
            && self.place(level, true)
            && (self.spaces[level as usize].probe > 0 || (admitted && self.paths.active.room() >= out.len() as u64));
        if close.is_none() {
            self.key_limit(level, now)?;
        }
        let (dcid, scid) = (self.paths.active.remote_cid, self.initial_local);
        let header = match self.kind(level) {
            PacketKind::Initial => Outgoing::Initial {
                dcid: &dcid,
                scid: &scid,
                token: self.initial_token.as_ref().map_or(&[], |t| t.bytes.as_slice()),
            },
            PacketKind::Handshake => Outgoing::Handshake {
                dcid: &dcid,
                scid: &scid,
            },
            PacketKind::ZeroRtt => Outgoing::ZeroRtt {
                dcid: &dcid,
                scid: &scid,
            },
            PacketKind::OneRtt => Outgoing::OneRtt {
                dcid: &dcid,
                spin: false,
                key_phase: self.one_rtt.as_ref().is_some_and(|keys| keys.phase),
            },
        };
        // A datagram with a frame of the paths has 1,200 bytes where the limit of the path allows
        // them (RFC 9000, sections 8.2.1 and 8.2.2).
        let full = out.len() >= DATAGRAM_MIN;
        let full_pad = full.then_some((DATAGRAM_MIN, level));
        let Ok(builder) = Builder::new(V1, out, header, number, number_len) else {
            return Ok(None);
        };
        let mut output = Output::new(builder, &self.budget);
        let room = output.room();
        let mut eliciting = false;
        // A close also tells the peer what arrived, because no later packet does.
        let kept = if close.is_some() { CLOSE_FRAME_MAX } else { 0 };
        self.spaces[level as usize]
            .ranges
            .write(&mut output.builder, now, kept)?;
        if let Some(close) = close {
            if output.builder.frame(&close.frame(level)).is_err() {
                return Ok(None);
            }
        } else {
            let pings = level == Level::Data && self.pings();
            let space = &mut self.spaces[level as usize];
            let after_ack = output.room();
            if admitted {
                if level == Level::Data {
                    let active = self.paths.active.addresses;
                    if let Some(slot) = self
                        .answers
                        .iter_mut()
                        .find(|slot| slot.is_some_and(|answer| answer.path == active))
                        && let Some(answer) = *slot
                        && output.builder.frame(&Frame::PathResponse { data: answer.data }).is_ok()
                    {
                        *slot = None;
                        pad = pad.or(full_pad);
                    }
                    if let Some(validation) = self.paths.validation.as_mut().filter(|validation| validation.send) {
                        let data = challenge(self.stream.as_ref(), self.random)?;
                        if output.track(&Frame::PathChallenge { data }, Record::Challenge).is_ok() {
                            validation.sent(data, full);
                            pad = pad.or(full_pad);
                        }
                    }
                }
                if level == Level::Data
                    && self.handshake_done
                    && output.track(&Frame::HandshakeDone, Record::HandshakeDone).is_ok()
                {
                    self.handshake_done = false;
                }
                if pings && output.builder.frame(&Frame::Ping).is_ok() {
                    self.ping = false;
                }
                space.resend(&self.streams, &mut output);
                let send = &mut space.send;
                while output.room() > CRYPTO_FRAME_HEAD
                    && let Some((offset, data)) = send.next(output.room() - CRYPTO_FRAME_HEAD)
                {
                    let len = data.len();
                    let record = Record::Range(DataRange::Crypto { offset, len });
                    if output.track(&Frame::Crypto { offset, data }, record).is_err() {
                        break;
                    }
                    send.sent(len);
                }
                if level == Level::Data {
                    self.ids.write(&mut output);
                    self.channels.write(&mut output);
                    self.streams.write(&mut output);
                }
            }
            // A probe with no slot is a PING with no record: its ACK shows which packets are lost.
            if space.probe > 0 && output.room() == after_ack {
                let _fits = output.builder.frame(&Frame::Ping);
            }
            eliciting = after_ack != output.room();
            // A packet that took no frame, because none fits, waits for the next datagram.
            if output.room() == room && pad.is_none_or(|(min, last)| min == 0 || level != last) {
                return Ok(None);
            }
        }
        let Output {
            mut builder, records, ..
        } = output;
        let before_pad = builder.room();
        if let Some((minimum, last)) = pad
            && (level == last || before_pad < COALESCED_ROOM)
        {
            builder.pad_to(minimum).map_err(|_| {
                Failure::local(Error::new(
                    Kind::Unsupported,
                    "the padding of a QUIC datagram did not fit it",
                ))
            })?;
        }
        let in_flight = eliciting || builder.room() < before_pad;
        let len = self.seal(level, builder, (number, dcid), now)?;
        self.ids.sent_to(self.paths.active.addresses.peer, dcid);
        self.spaces[level as usize].history.ect_sent += u64::from(mark == Ecn::Ect0);
        // A bare ACK has a record of no bytes too: a later ACK of its space that covers it shows
        // that the path delivered between the packets around it, so a loss run across it breaks
        // only then (RFC 9002, section 7.6.2). It can also be the largest number in an ACK that
        // covers a live elicitor. Bare ACKs back to back share one record, and a record that
        // waits too long gets a PING into the next packet of its space.
        let history = &mut self.spaces[level as usize].history;
        if close.is_none()
            && (in_flight || !history.extend(&mut self.paths, number, now, mark))
            && self.place(level, eliciting)
        {
            let bytes = if in_flight {
                recovery::datagram(len).map_err(Failure::local)?
            } else {
                0
            };
            self.spaces[level as usize].history.insert(
                &mut self.paths,
                Sent {
                    mark,
                    number,
                    time: now,
                    bytes,
                    eliciting,
                    records,
                    batched: batched && in_flight,
                },
            );
        }
        if eliciting {
            if self.spaces[level as usize].probe > 0 {
                self.paths.active.probes = self.paths.active.probes.saturating_add(1);
            }
            if core::mem::take(&mut self.received) {
                self.last_activity = now;
            }
        }
        Ok(Some(len))
    }

    /// Updates the 1-RTT keys of this end before the key seals the last packet of its limit
    /// (RFC 9001, sections 6 and 6.6). A key update needs a confirmed handshake. After the first
    /// one, it also needs an acknowledgement of a packet of the current phase. Without them, and
    /// for the keys of the handshake, which do not update, the connection ends with
    /// AEAD_LIMIT_REACHED, and the last packet of the key carries that close.
    fn key_limit(&mut self, level: Level, now: Instant) -> Result<(), Failure> {
        if self
            .key_use(level)
            .is_none_or(|(sealed, limit)| sealed < limit.saturating_sub(1))
        {
            return Ok(());
        }
        let keys = self.one_rtt.as_ref().filter(|_| level == Level::Data);
        if let Some(keys) = keys
            && self.confirmed
            && (!keys.updated || keys.acknowledged)
        {
            let until = after(now, 3 * self.pto())?;
            self.one_rtt.as_mut().expect("this space has 1-RTT keys").update(until);
            // The next update needs an acknowledgement of a packet of this phase, and an end that
            // sends only ACK frames gets none: the first packet of the phase elicits one.
            self.ping = true;
            return Ok(());
        }
        let reason = if level == Level::Data {
            "the QUIC packet key reached its limit, and the peer did not acknowledge the last key update"
        } else {
            "the QUIC packet key of the handshake reached its limit"
        };
        Err(Failure::transport(
            ErrorCode::AEAD_LIMIT_REACHED,
            0,
            Error::new(Kind::Overload, reason),
        ))
    }
}
