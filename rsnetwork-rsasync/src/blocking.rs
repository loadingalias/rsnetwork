//! Blocking jobs, such as host lookups, on the blocking service of the runtime.

use core::net::SocketAddr;
use core::num::NonZeroUsize;
use std::io;

use rsasync::blocking::{Failed, Reason, Submitter, Waiter};
use rsnetwork::drive::{Error, Kind};
use rsnetwork::tls::HostTrust;

/// The refusal of a job when each job slot of the service is in use.
const FULL: Error = Error::new(Kind::Overload, "each job slot of the blocking service is in use");

/// The refusal of a job when the budget of the runtime cannot hold it.
const BUDGET: Error = Error::new(
    Kind::Overload,
    "the budget of the runtime cannot hold the blocking job and its result",
);

/// The refusal of a job when the service stopped before the job ran.
const ENDED: Error = Error::new(Kind::Cancelled, "the blocking service stopped before the job ran");

/// The refusal of a job that panicked.
const PANICKED: Error = Error::new(Kind::Cancelled, "the blocking job panicked");

/// Blocking jobs, for example host lookups, on the blocking service of an rsasync runtime.
///
/// The service bounds its threads and its jobs, and charges each job to the budget of the
/// runtime, so a full service refuses a job and runs nothing. A job keeps its slot until it
/// returns, also when its caller drops the future: the service cannot stop a job that runs.
/// Clones share the service.
#[derive(Clone, Debug)]
pub struct Blocking {
    submitter: Submitter,
}

impl Blocking {
    /// The jobs of the service of `submitter`, for example the service of a runtime that
    /// `Handle::blocking` gives.
    pub const fn new(submitter: Submitter) -> Self {
        Self { submitter }
    }

    /// Runs `job` on the service, and gives its result. Refuses with [`Kind::Overload`], and runs
    /// nothing, when each job slot is in use or the budget cannot hold the job, and with
    /// [`Kind::Cancelled`] when the service stopped or the job panicked.
    pub async fn run<T: Send + 'static>(&self, job: impl FnOnce() -> T + Send + 'static) -> Result<T, Error> {
        let mut waiter = submit(&self.submitter, job)?;
        waiter.wait().await.map_err(|failed| match failed {
            Failed::Panicked => PANICKED,
            _ => ENDED,
        })
    }

    /// The explicit host trust profile, whose evaluations are jobs here, for
    /// [`Trust::Host`](rsnetwork::tls::Trust::Host). When the service has no free slot, a
    /// handshake ends with [`Kind::Overload`]. An evaluation keeps its slot until the operating
    /// system returns, also when its connection ends first. Refuses with [`Kind::Unsupported`] on
    /// a target with no trust service.
    pub fn host_trust(&self) -> Result<HostTrust, Error> {
        let submitter = self.submitter.clone();
        // The evaluation gives its verdict to the connection, so nothing waits for the job.
        HostTrust::new(move |evaluation| submit(&submitter, move || evaluation.run()).map(drop))
    }

    /// Looks up the addresses of `host` with the resolver of the system, as one blocking job.
    /// Gives at most `addresses_max` addresses, in the order of the resolver, with `port`. The
    /// outer result is the admission of the job, as [`run`](Self::run) says. The inner result is
    /// the answer of the resolver.
    pub async fn lookup(
        &self,
        host: &str,
        port: u16,
        addresses_max: NonZeroUsize,
    ) -> Result<io::Result<Vec<SocketAddr>>, Error> {
        let looked = self.lookup_with(host, port, addresses_max, || Ok(())).await?;
        Ok(looked.map(|(addresses, ())| addresses))
    }

    /// Looks up `host` as [`lookup`](Self::lookup) does. The job holds the output of `admit` until
    /// it returns, also after its caller dropped the future.
    pub(crate) async fn lookup_with<T: Send + 'static>(
        &self,
        host: &str,
        port: u16,
        addresses_max: NonZeroUsize,
        admit: impl FnOnce() -> Result<T, Error>,
    ) -> Result<io::Result<(Vec<SocketAddr>, T)>, Error> {
        let mut name = String::new();
        if name.try_reserve_exact(host.len()).is_err() {
            return Ok(Err(io::ErrorKind::OutOfMemory.into()));
        }
        name.push_str(host);
        let held = admit()?;
        self.run(move || rsnetwork::host::addresses((name.as_str(), port), addresses_max).map(|found| (found, held)))
            .await
    }
}

fn submit<T: Send + 'static>(
    submitter: &Submitter,
    job: impl FnOnce() -> T + Send + 'static,
) -> Result<Waiter<T>, Error> {
    submitter.submit(job).map_err(|refused| match refused.reason() {
        Reason::Full => FULL,
        Reason::Budget(_) => BUDGET,
        _ => ENDED,
    })
}
