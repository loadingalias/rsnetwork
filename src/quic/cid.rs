//! The active connection IDs in each direction and the control frames that keep them in sync.

use core::net::SocketAddr;

use super::endpoint::Token;
use super::frame::Frame;
use super::recovery::{Output, Record};
use super::{ConnectionId, ErrorCode};

/// The most connection IDs that one end keeps of the other: the largest
/// [`Limits::connection_ids_max`](super::Limits::connection_ids_max).
pub const CONNECTION_IDS_MAX: u8 = 8;
/// The places of the IDs of each direction.
const PLACES: usize = CONNECTION_IDS_MAX as usize;
/// The smallest limit of active IDs, which each end allows (RFC 9000, section 18.2).
const LIMIT_MIN: usize = 2;
/// The addresses of the peer that a stateless reset can come from, each with the connection ID
/// that this end sent to it. They are the active path, the path that the connection left, and one
/// path that the peer probes.
pub(super) const RESET_ROUTES: usize = 3;
/// The stateless resets that are valid for a connection: an address and a token of the peer.
pub(super) type Resets = [Option<(SocketAddr, [u8; 16])>; RESET_ROUTES];

#[derive(Clone, Copy)]
pub(super) struct Id {
    pub(super) sequence: u64,
    pub(super) id: ConnectionId,
    pub(super) reset: Option<[u8; 16]>,
}

#[derive(Clone, Copy)]
struct Local {
    id: Id,
    send: bool,
}

#[derive(Clone, Copy)]
struct Retire {
    sequence: u64,
    send: bool,
}

pub(super) struct Ids {
    /// The IDs of this end. The first `issue` places hold them.
    local: [Option<Local>; PLACES],
    /// Whether `local` changed after the endpoint took its IDs.
    changed: bool,
    /// The IDs of the peer. The first `keep` places hold them.
    remote: [Option<Id>; PLACES],
    /// The address and the connection ID of the peer of the newest datagrams of this end, the
    /// newest first. A stateless reset from one of these addresses is valid with the token of its
    /// connection ID (RFC 9000, section 10.3.1).
    used: [Option<(SocketAddr, ConnectionId)>; RESET_ROUTES],
    /// Whether the resets changed after the endpoint took them: with a datagram to a new pair, or a
    /// retired ID. A new ID has no datagram yet, and a client gives no token with its first one.
    moved: bool,
    /// The IDs of the peer that this end keeps: its own limit.
    keep: usize,
    /// The IDs that this end issues: the smaller of its own limit and the limit of the peer, or
    /// the smallest limit before the parameters of the peer.
    issue: usize,
    /// The largest retire_prior_to received, including on reordered frames.
    prior: u64,
    next: u64,
    /// The retirements that wait for their acknowledgement: twice the IDs that this end keeps, as
    /// RFC 9000, section 5.1.2, asks.
    retire: [Option<Retire>; 2 * PLACES],
    pub(super) token: Option<Token>,
    pub(super) send_token: bool,
}

impl Ids {
    /// The IDs of a connection whose first ID is `local`, which keeps `keep` IDs of the peer:
    /// 2 to [`CONNECTION_IDS_MAX`].
    pub(super) fn new(local: ConnectionId, keep: u8) -> Self {
        let first = Id {
            sequence: 0,
            id: local,
            reset: None,
        };
        let mut ids = Self {
            local: [None; PLACES],
            changed: true,
            remote: [None; PLACES],
            used: [None; RESET_ROUTES],
            moved: false,
            keep: usize::from(keep),
            issue: LIMIT_MIN,
            prior: 0,
            next: 1,
            retire: [None; 2 * PLACES],
            token: None,
            send_token: false,
        };
        ids.local[0] = Some(Local { id: first, send: false });
        ids
    }

    /// Takes the limit of active IDs of the peer: this end issues at most that many, and at most
    /// its own limit.
    pub(super) fn peer_limit(&mut self, limit: u64) {
        self.issue = self
            .keep
            .min(usize::try_from(limit).unwrap_or(usize::MAX))
            .max(LIMIT_MIN);
    }

    pub(super) fn issued(&self) -> [Option<ConnectionId>; PLACES] {
        self.local.each_ref().map(|slot| slot.as_ref().map(|l| l.id.id))
    }

    /// The IDs of this end when they changed after the last call. Each step of a connection asks.
    pub(super) fn changed(&mut self) -> Option<[Option<ConnectionId>; PLACES]> {
        core::mem::take(&mut self.changed).then(|| self.issued())
    }

    /// Whether `id` is a live ID of this end. Each packet asks, so this reads the IDs in place.
    pub(super) fn issues(&self, id: ConnectionId) -> bool {
        self.local.iter().flatten().any(|local| local.id.id == id)
    }

    /// Records a datagram to the address `peer` with the connection ID `dcid` of the peer, as the
    /// newest pair. A pair of a retired connection ID leaves, and then the oldest pair.
    pub(super) fn sent_to(&mut self, peer: SocketAddr, dcid: ConnectionId) {
        let newest = Some((peer, dcid));
        if self.used[0] == newest {
            return;
        }
        let mut used = [None; RESET_ROUTES];
        used[0] = newest;
        let older = self
            .used
            .into_iter()
            .flatten()
            .filter(|old| Some(*old) != newest && self.peer(old.1).is_some());
        for (slot, old) in used[1..].iter_mut().zip(older) {
            *slot = Some(old);
        }
        (self.used, self.moved) = (used, true);
    }

    /// Each stateless reset that is valid for this connection. It has an address of the peer that
    /// this end sent to, and the token of the connection ID that this end used there. A retired
    /// connection ID has no token (RFC 9000, section 10.3.1).
    pub(super) fn resets(&self) -> Resets {
        self.used.map(|used| {
            let (peer, id) = used?;
            Some((peer, self.peer(id)?.reset?))
        })
    }

    /// The valid resets when they can differ from those of the last call. Each step of a connection asks.
    pub(super) fn changed_resets(&mut self) -> Option<Resets> {
        core::mem::take(&mut self.moved).then(|| self.resets())
    }

    pub(super) fn first_peer(&mut self, id: ConnectionId, reset: Option<[u8; 16]>) {
        self.remote[0] = Some(Id { sequence: 0, id, reset });
    }

    /// Takes the connection ID of the preferred address of the server, with its sequence number 1
    /// (RFC 9000, section 5.1.1). Refuses an ID or a token that the handshake ID has.
    pub(super) fn preferred_peer(&mut self, id: ConnectionId, reset: [u8; 16]) -> Result<(), ErrorCode> {
        let first = self.remote[0].ok_or(ErrorCode::PROTOCOL_VIOLATION)?;
        if first.id == id || first.reset == Some(reset) {
            return Err(ErrorCode::TRANSPORT_PARAMETER_ERROR);
        }
        self.remote[1] = Some(Id {
            sequence: 1,
            id,
            reset: Some(reset),
        });
        Ok(())
    }

    pub(super) fn peer(&self, cid: ConnectionId) -> Option<Id> {
        self.remote.iter().flatten().find(|p| p.id == cid).copied()
    }

    /// A connection ID of the peer that no path uses. `used` has the ID of each path.
    pub(super) fn spare(&self, used: [ConnectionId; 3]) -> Option<Id> {
        self.remote.iter().flatten().find(|p| !used.contains(&p.id)).copied()
    }

    pub(super) fn rotate(&mut self, old: u64) -> Result<(), ErrorCode> {
        self.retire_peer(old)?;
        self.prior = self.prior.max(old + 1);
        Ok(())
    }

    pub(super) fn issue(&mut self, id: ConnectionId, reset: [u8; 16]) -> Result<(), ErrorCode> {
        let slot = self.local[..self.issue]
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(ErrorCode::CONNECTION_ID_LIMIT_ERROR)?;
        let sequence = self.next;
        self.next = sequence
            .checked_add(1)
            .filter(|_| sequence <= super::VARINT_MAX)
            .ok_or(ErrorCode::INTERNAL_ERROR)?;
        *slot = Some(Local {
            id: Id {
                sequence,
                id,
                reset: Some(reset),
            },
            send: true,
        });
        self.changed = true;
        Ok(())
    }

    /// Issues the connection ID of the preferred address, which the transport parameters carry
    /// with its token, so no NEW_CONNECTION_ID frame carries it. It is the second ID, with the
    /// sequence number 1 (RFC 9000, section 5.1.1).
    pub(super) fn offer(&mut self, id: ConnectionId, reset: [u8; 16]) -> Result<(), ErrorCode> {
        self.issue(id, reset)?;
        if let Some(local) = self.local.iter_mut().flatten().find(|l| l.id.id == id) {
            local.send = false;
        }
        Ok(())
    }

    /// Whether this end can issue one more connection ID.
    pub(super) fn has_room(&self) -> bool {
        self.local[..self.issue].iter().any(Option::is_none)
    }

    pub(super) fn retire_local(&mut self, sequence: u64, destination: ConnectionId) -> Result<bool, ErrorCode> {
        if sequence >= self.next {
            return Err(ErrorCode::PROTOCOL_VIOLATION);
        }
        let Some(slot) = self
            .local
            .iter_mut()
            .find(|s| s.is_some_and(|l| l.id.sequence == sequence))
        else {
            return Ok(false);
        };
        if slot.is_some_and(|l| l.id.id == destination) {
            return Err(ErrorCode::PROTOCOL_VIOLATION);
        }
        *slot = None;
        self.changed = true;
        Ok(true)
    }

    fn owe_retirement(&mut self, sequence: u64) -> Result<(), ErrorCode> {
        if self.retire.iter().flatten().any(|r| r.sequence == sequence) {
            return Ok(());
        }
        let slot = self
            .retire
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(ErrorCode::CONNECTION_ID_LIMIT_ERROR)?;
        *slot = Some(Retire { sequence, send: true });
        Ok(())
    }

    pub(super) fn retire_peer(&mut self, sequence: u64) -> Result<(), ErrorCode> {
        self.owe_retirement(sequence)?;
        if let Some(slot) = self
            .remote
            .iter_mut()
            .find(|p| p.is_some_and(|p| p.sequence == sequence))
        {
            *slot = None;
            self.moved = true;
        }
        Ok(())
    }

    pub(super) fn receive(&mut self, new: Id, prior: u64, current: ConnectionId) -> Result<ConnectionId, ErrorCode> {
        if current.as_bytes().is_empty() {
            return Err(ErrorCode::PROTOCOL_VIOLATION);
        }
        self.prior = self.prior.max(prior);
        let mut duplicate = false;
        for old in self.remote.into_iter().flatten() {
            if old.sequence == new.sequence {
                if old.id != new.id || old.reset != new.reset {
                    return Err(ErrorCode::PROTOCOL_VIOLATION);
                }
                duplicate = true;
            } else if old.id == new.id || old.reset == new.reset {
                return Err(ErrorCode::PROTOCOL_VIOLATION);
            }
            if old.sequence < self.prior {
                self.retire_peer(old.sequence)?;
            }
        }
        if new.sequence < self.prior || self.retire.iter().flatten().any(|r| r.sequence == new.sequence) {
            self.owe_retirement(new.sequence)?;
        } else if !duplicate {
            let slot = self.remote[..self.keep]
                .iter_mut()
                .find(|p| p.is_none())
                .ok_or(ErrorCode::CONNECTION_ID_LIMIT_ERROR)?;
            *slot = Some(new);
        }
        Ok(self
            .peer(current)
            .or_else(|| self.remote.iter().flatten().next().copied())
            .ok_or(ErrorCode::PROTOCOL_VIOLATION)?
            .id)
    }

    pub(super) fn pending(&self) -> bool {
        self.send_token || self.local.iter().flatten().any(|l| l.send) || self.retire.iter().flatten().any(|r| r.send)
    }

    pub(super) fn write(&mut self, out: &mut Output<'_, '_>) {
        for local in self.local.iter_mut().flatten().filter(|l| l.send) {
            let Id { sequence, id, reset } = local.id;
            let frame = Frame::NewConnectionId {
                sequence,
                retire_prior_to: 0,
                id,
                reset_token: reset.expect("an issued ID has a token"),
            };
            if out.track(&frame, Record::IssueId(sequence)).is_err() {
                return;
            }
            local.send = false;
        }
        for r in self.retire.iter_mut().flatten().filter(|r| r.send) {
            if out
                .track(
                    &Frame::RetireConnectionId { sequence: r.sequence },
                    Record::RetireId(r.sequence),
                )
                .is_err()
            {
                return;
            }
            r.send = false;
        }
        if self.send_token
            && let Some(token) = &self.token
            && out
                .track(&Frame::NewToken { token: token.bytes() }, Record::NewToken)
                .is_ok()
        {
            self.send_token = false;
        }
    }

    pub(super) fn lost(&mut self, record: Record) {
        match record {
            Record::IssueId(n) => {
                if let Some(l) = self.local.iter_mut().flatten().find(|l| l.id.sequence == n) {
                    l.send = true;
                }
            }
            Record::RetireId(n) => {
                if let Some(r) = self.retire.iter_mut().flatten().find(|r| r.sequence == n) {
                    r.send = true;
                }
            }
            Record::NewToken => self.send_token = self.token.is_some(),
            _ => {}
        }
    }

    pub(super) fn acknowledged(&mut self, record: Record) {
        match record {
            Record::RetireId(n) => {
                if let Some(r) = self.retire.iter_mut().find(|r| r.is_some_and(|r| r.sequence == n)) {
                    *r = None;
                }
            }
            Record::NewToken => {
                self.token = None;
                self.send_token = false;
            }
            _ => {}
        }
    }
}
