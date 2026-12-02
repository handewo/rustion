//! What one user's running commands are, for `rjobs` and `rkill` from any
//! of their sessions.
//!
//! In memory only: closing the bastion ends every job, as it ends every
//! command, and the table is the user's to see, no one else's.

use crate::database::Uuid;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

/// Every command its owner's sessions have running: fish's `jobs` for the
/// bastion. Numbers come from one process-wide counter and are never
/// reused, so a number that has left the table never names a later
/// command: a stale `rkill` can only ever say "No such job".
#[derive(Clone, Default)]
pub(crate) struct RunningJobs(Arc<Mutex<Table>>);

struct Table {
    /// The number the next registration takes. Never reset, empty table or
    /// not: a number that has gone never comes back, so the guard removes
    /// its entry by number with nothing to check.
    next_number: u64,
    /// Keyed by the job number, which never repeats.
    entries: HashMap<u64, Entry>,
}

impl Default for Table {
    fn default() -> Self {
        Self {
            // Fish numbers jobs from 1; so does `rkill`.
            next_number: 1,
            entries: HashMap::new(),
        }
    }
}

struct Entry {
    user: Uuid,
    /// The line as the user typed it.
    line: String,
    /// The binding as the `>` menu shows it (`user@target`).
    target: String,
    started: std::time::Instant,
    kill: mpsc::Sender<()>,
}

/// What one running command shows in `rjobs`.
pub(crate) struct JobView {
    pub number: u64,
    pub target: String,
    pub line: String,
    pub elapsed: Duration,
}

impl JobView {
    /// How long the command has run, as a row shows it: `748ms`, `2s`,
    /// `5m03s`, `3h05m`, `2d05h`. Whole seconds once it has one, and the
    /// two units that matter — enough to tell a hung command from a long
    /// one, without a column of microseconds.
    pub(crate) fn age(&self) -> String {
        let secs = self.elapsed.as_secs();
        if self.elapsed < Duration::from_secs(1) {
            return format!("{}ms", self.elapsed.subsec_millis());
        }
        match (secs / 86_400, secs / 3_600 % 24, secs / 60 % 60) {
            (0, 0, 0) => format!("{secs}s"),
            (0, 0, mins) => format!("{mins}m{:02}s", secs % 60),
            (0, hours, mins) => format!("{hours}h{mins:02}m"),
            (days, hours, _) => format!("{days}d{hours:02}h"),
        }
    }
}

/// Removes its job when dropped. The run's every exit path — an error's
/// `?` included — goes through one scope, so the table needs no other
/// bookkeeping.
pub(crate) struct JobGuard {
    number: u64,
    jobs: RunningJobs,
}

impl JobGuard {
    /// The job's number, as `rjobs` lists it and the run's audit row keeps it.
    pub(crate) fn number(&self) -> u64 {
        self.number
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        self.jobs
            .0
            .lock()
            .expect("the job table lock is poisoned; an ended job cannot leave the table")
            .entries
            .remove(&self.number);
    }
}

impl RunningJobs {
    /// Register a command `user` started on `target`, `line` as typed.
    /// Returns the guard that removes the entry when dropped, and the
    /// receiver the running command listens on for its kill.
    pub(crate) fn register(
        &self,
        user: Uuid,
        target: &str,
        line: &str,
    ) -> (JobGuard, mpsc::Receiver<()>) {
        let (kill, kill_rx) = mpsc::channel(1);
        let mut table = self
            .0
            .lock()
            .expect("the job table lock is poisoned; a job cannot be registered");
        let number = table.next_number;
        table.next_number += 1;
        table.entries.insert(
            number,
            Entry {
                user,
                line: line.to_owned(),
                target: target.to_owned(),
                started: std::time::Instant::now(),
                kill,
            },
        );
        (
            JobGuard {
                number,
                jobs: self.clone(),
            },
            kill_rx,
        )
    }

    /// The user's running commands, lowest number first, ages counted now.
    pub(crate) fn list(&self, user: Uuid) -> Vec<JobView> {
        let mut views: Vec<_> = self
            .0
            .lock()
            .expect("the job table lock is poisoned; rjobs cannot list")
            .entries
            .iter()
            .filter(|(_, e)| e.user == user)
            .map(|(&number, e)| JobView {
                number,
                target: e.target.clone(),
                line: e.line.clone(),
                elapsed: e.started.elapsed(),
            })
            .collect();
        views.sort_by_key(|v| v.number);
        views
    }

    /// Stop the user's job `number`. `false` when no such job runs — it
    /// ended, never was, or belongs to someone else.
    pub(crate) fn kill(&self, user: Uuid, number: u64) -> bool {
        let mut table = self
            .0
            .lock()
            .expect("the job table lock is poisoned; rkill cannot stop the job");
        let Some(entry) = table.entries.get(&number) else {
            return false;
        };
        // Numbers are process-wide, and `rjobs` shows their gaps, so the
        // owner check is what keeps a guessed number from stopping a
        // stranger's command.
        if entry.user != user {
            return false;
        }
        match entry.kill.try_send(()) {
            // A stop already pending is stopping it.
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => true,
            // The command is gone; the entry lingered for its guard.
            Err(mpsc::error::TrySendError::Closed(_)) => {
                table.entries.remove(&number);
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[test]
    fn numbers_are_never_reused() {
        let jobs = RunningJobs::default();
        let user = Uuid::nil();
        let rows = |j: &RunningJobs| {
            j.list(user)
                .iter()
                .map(|v| format!("{} {}", v.number, v.line))
                .collect::<Vec<_>>()
        };
        let (one, _) = jobs.register(user, "t", "one");
        let (two, _) = jobs.register(user, "t", "two");
        assert_eq!(rows(&jobs), ["1 one", "2 two"]);
        drop(one);
        let (three, _) = jobs.register(user, "t", "three");
        // The freed 1 is not handed out again, and a stale `rkill 1`
        // names nothing at all rather than whatever came after.
        assert_eq!(rows(&jobs), ["2 two", "3 three"]);
        assert!(!jobs.kill(user, 1));
        drop((two, three));
        // Emptying the table does not reset the counter either.
        let (four, _) = jobs.register(user, "t", "four");
        assert_eq!(rows(&jobs), ["4 four"]);
        drop(four);
    }

    /// The number a run's audit row keeps is the one `rjobs` lists for it.
    #[test]
    fn a_guard_knows_its_number() {
        let jobs = RunningJobs::default();
        let user = Uuid::nil();
        let (one, _) = jobs.register(user, "t", "one");
        let (two, _) = jobs.register(user, "t", "two");
        assert_eq!((one.number(), two.number()), (1, 2));
        assert_eq!(jobs.list(user)[1].number, two.number());
        drop((one, two));
    }

    #[tokio::test]
    async fn two_users_jobs_do_not_mix() {
        let jobs = RunningJobs::default();
        let (u1, u2) = (Uuid::nil(), Uuid::max());
        let (g1, mut r1) = jobs.register(u1, "a", "one");
        let (g2, mut r2) = jobs.register(u2, "b", "two");
        // One counter for the process: numbers interleave across users.
        for (user, line, number) in [(u1, "one", 1), (u2, "two", 2)] {
            let view = jobs.list(user);
            assert_eq!(view.len(), 1, "{line}");
            assert_eq!((view[0].number, view[0].line.as_str()), (number, line));
        }
        // One user's number names nothing for another.
        assert!(!jobs.kill(u2, 1));
        assert!(jobs.kill(u1, 1));
        assert!(matches!(
            timeout(Duration::from_millis(100), r1.recv()).await,
            Ok(Some(()))
        ));
        assert!(
            timeout(Duration::from_millis(100), r2.recv())
                .await
                .is_err()
        );
        drop((g1, g2));
    }

    #[tokio::test]
    async fn a_kill_reaches_only_its_own_job() {
        let jobs = RunningJobs::default();
        let user = Uuid::nil();
        let (one, mut r1) = jobs.register(user, "t", "one");
        let (two, mut r2) = jobs.register(user, "t", "two");
        assert!(jobs.kill(user, 1));
        assert!(
            timeout(Duration::from_millis(100), r2.recv())
                .await
                .is_err()
        );
        assert!(matches!(
            timeout(Duration::from_millis(100), r1.recv()).await,
            Ok(Some(()))
        ));
        // Naming a job twice is one stop, not an error; an unknown number
        // is no job.
        assert!(jobs.kill(user, 1));
        assert!(!jobs.kill(user, 9));
        drop((one, two));
    }

    /// A command that has ended has dropped its receiver before its guard:
    /// no such job, and the entry goes.
    #[tokio::test]
    async fn a_kill_on_an_ended_job_reports_it_gone() {
        let jobs = RunningJobs::default();
        let (guard, kill_rx) = jobs.register(Uuid::nil(), "t", "one");
        let number = jobs.list(Uuid::nil())[0].number;
        drop(kill_rx);
        assert!(!jobs.kill(Uuid::nil(), number));
        assert!(jobs.list(Uuid::nil()).is_empty());
        drop(guard);
    }

    #[test]
    fn dropping_the_guard_removes_the_job() {
        let jobs = RunningJobs::default();
        let (guard, _) = jobs.register(Uuid::nil(), "t", "one");
        drop(guard);
        assert!(jobs.list(Uuid::nil()).is_empty());
    }

    /// The two units that matter, no spaces: a row keeps its columns, and
    /// nothing below a second is worth a glance at a list.
    #[test]
    fn an_age_shows_the_two_units_that_matter() {
        let age = |elapsed: Duration| {
            JobView {
                number: 1,
                target: String::new(),
                line: String::new(),
                elapsed,
            }
            .age()
        };
        assert_eq!(age(Duration::new(0, 748_591_783)), "748ms");
        assert_eq!(age(Duration::from_secs(2)), "2s");
        assert_eq!(age(Duration::from_secs(59)), "59s");
        assert_eq!(age(Duration::from_secs(65)), "1m05s");
        assert_eq!(age(Duration::from_secs(60)), "1m00s");
        assert_eq!(age(Duration::from_secs(3 * 3_600 + 5 * 60)), "3h05m");
        assert_eq!(age(Duration::from_secs(3_600)), "1h00m");
        assert_eq!(age(Duration::from_secs(2 * 86_400 + 5 * 3_600)), "2d05h");
        assert_eq!(age(Duration::from_secs(86_400)), "1d00h");
    }
}
