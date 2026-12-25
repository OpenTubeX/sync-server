use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

use tokio::sync::oneshot;

struct Waiter {
    device: String,
    sender: oneshot::Sender<()>,
}

/// The requests waiting for a change, by account.
static WAITERS: LazyLock<Mutex<HashMap<String, Vec<Waiter>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// A registered request, which leaves the registry when it ends.
pub struct ChangeWaiter {
    account: String,
    /// Resolves once [`notify`] reports a change for this account and device.
    pub changed: oneshot::Receiver<()>,
}

pub fn wait_for_change(account: &str, device: &str) -> ChangeWaiter {
    let (sender, changed) = oneshot::channel();
    WAITERS
        .lock()
        .unwrap()
        .entry(account.to_owned())
        .or_default()
        .push(Waiter {
            device: device.to_owned(),
            sender,
        });
    ChangeWaiter {
        account: account.to_owned(),
        changed,
    }
}

impl Drop for ChangeWaiter {
    fn drop(&mut self) {
        self.changed.close();
        let mut waiters = WAITERS.lock().unwrap();
        if let Some(entries) = waiters.get_mut(&self.account) {
            entries.retain(|waiter| !waiter.sender.is_closed());
            if entries.is_empty() {
                waiters.remove(&self.account);
            }
        }
    }
}

pub fn notify(account: &str, recipient: Option<&str>) {
    let mut waiters = WAITERS.lock().unwrap();
    let Some(entries) = waiters.get_mut(account) else {
        return;
    };
    for waiter in entries.extract_if(.., |waiter| {
        recipient.is_none_or(|device| device == waiter.device)
    }) {
        let _ = waiter.sender.send(());
    }
    if entries.is_empty() {
        waiters.remove(account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[actix_rt::test]
    async fn change_before_poll_is_not_lost_and_accounts_are_isolated() {
        let mut a = wait_for_change("a", "phone");
        let mut b = wait_for_change("b", "phone");
        notify("a", None);
        actix_web::rt::time::timeout(std::time::Duration::from_millis(50), &mut a.changed)
            .await
            .unwrap()
            .unwrap();
        assert!(
            actix_web::rt::time::timeout(std::time::Duration::from_millis(5), &mut b.changed)
                .await
                .is_err()
        );
        drop((a, b));
        assert!(!WAITERS.lock().unwrap().contains_key("a"));
        assert!(!WAITERS.lock().unwrap().contains_key("b"));
    }
    #[actix_rt::test]
    async fn device_request_does_not_wake_another_device() {
        let mut phone = wait_for_change("targeted", "phone");
        let mut laptop = wait_for_change("targeted", "laptop");
        notify("targeted", Some("phone"));
        actix_web::rt::time::timeout(std::time::Duration::from_millis(50), &mut phone.changed)
            .await
            .unwrap()
            .unwrap();
        assert!(
            actix_web::rt::time::timeout(std::time::Duration::from_millis(5), &mut laptop.changed)
                .await
                .is_err()
        );
    }
}
