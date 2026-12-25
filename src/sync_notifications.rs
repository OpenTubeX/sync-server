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

/// Resolves once [`notify`] reports a change for this account and device.
pub fn wait_for_change(account: &str, device: &str) -> oneshot::Receiver<()> {
    let (sender, receiver) = oneshot::channel();
    let mut waiters = WAITERS.lock().unwrap();
    let entries = waiters.entry(account.to_owned()).or_default();
    // Drop the waiters of requests that ended without a change.
    entries.retain(|waiter| !waiter.sender.is_closed());
    entries.push(Waiter {
        device: device.to_owned(),
        sender,
    });
    receiver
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
        let a = wait_for_change("a", "phone");
        let b = wait_for_change("b", "phone");
        notify("a", None);
        actix_web::rt::time::timeout(std::time::Duration::from_millis(50), a)
            .await
            .unwrap()
            .unwrap();
        assert!(
            actix_web::rt::time::timeout(std::time::Duration::from_millis(5), b)
                .await
                .is_err()
        );
    }
    #[actix_rt::test]
    async fn device_request_does_not_wake_another_device() {
        let phone = wait_for_change("targeted", "phone");
        let laptop = wait_for_change("targeted", "laptop");
        notify("targeted", Some("phone"));
        actix_web::rt::time::timeout(std::time::Duration::from_millis(50), phone)
            .await
            .unwrap()
            .unwrap();
        assert!(
            actix_web::rt::time::timeout(std::time::Duration::from_millis(5), laptop)
                .await
                .is_err()
        );
    }
}
