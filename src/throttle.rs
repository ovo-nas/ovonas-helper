//! Helper 侧的二次认证限流。
//!
//! 为什么 Helper 也要做：Web 的登录限速保护的是"登录"，而二次认证是**已登录会话**
//! 反复调用 `VerifyPassword`。如果 Core 被攻破或会话被盗，攻击者可以拿它当密码
//! 猜测代理；Helper 是唯一看到真实密码校验结果的地方，必须自己限流。
//!
//! 规则与 Core 登录一致（读 `[auth]`）：同一管理员连续失败 `login_max_failures` 次后
//! 锁定 `lockout_minutes` 分钟。成功一次即清零。锁定状态只在进程内，Helper 重启会
//! 重置——这是可接受的：重启本身需要 root，且 PAM 侧（pam_faillock 若启用）仍生效。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 单次检查结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleDecision {
    Allowed,
    /// 仍在锁定期内；`retry_after` 为剩余时间。
    Locked {
        retry_after: Duration,
    },
}

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    failures: u32,
    locked_until: Option<Instant>,
}

/// 按管理员用户名计数的失败限流器。
#[derive(Debug)]
pub struct AuthThrottle {
    max_failures: u32,
    lockout: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

/// 表的上限；超过后清理"既没锁定也没失败计数"的空条目，防止随机用户名撑爆内存。
const MAX_ENTRIES: usize = 1024;

impl AuthThrottle {
    #[must_use]
    pub fn new(max_failures: u32, lockout: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            lockout,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// 检查是否允许尝试。过期的锁会自动清除。
    #[must_use]
    pub fn check(&self, user: &str, now: Instant) -> ThrottleDecision {
        let mut entries = match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        let Some(entry) = entries.get_mut(user) else {
            return ThrottleDecision::Allowed;
        };

        match entry.locked_until {
            Some(until) if until > now => ThrottleDecision::Locked {
                retry_after: until - now,
            },
            Some(_) => {
                // 锁定期已过：重置计数。
                entry.locked_until = None;
                entry.failures = 0;
                ThrottleDecision::Allowed
            }
            None => ThrottleDecision::Allowed,
        }
    }

    /// 记录一次失败；达到阈值时开始锁定。
    pub fn record_failure(&self, user: &str, now: Instant) {
        let mut entries = match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };

        if !entries.contains_key(user) && entries.len() >= MAX_ENTRIES {
            let now_for_prune = now;
            // 只保留仍在锁定期的条目；仍有压力时淘汰一个任意条目，保证内存有界。
            entries.retain(|_, entry| {
                entry
                    .locked_until
                    .is_some_and(|until| until > now_for_prune)
            });
            if entries.len() >= MAX_ENTRIES
                && let Some(evict) = entries.keys().next().cloned()
            {
                entries.remove(&evict);
            }
        }

        let entry = entries.entry(user.to_owned()).or_default();
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.max_failures {
            entry.failures = 0;
            entry.locked_until = Some(now + self.lockout);
        }
    }

    /// 成功后清除该用户的失败记录。
    pub fn record_success(&self, user: &str) {
        let mut entries = match self.entries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        entries.remove(user);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn throttle() -> AuthThrottle {
        AuthThrottle::new(3, Duration::from_secs(60))
    }

    #[test]
    fn locks_after_threshold_failures() {
        let throttle = throttle();
        let now = Instant::now();

        for _ in 0..2 {
            throttle.record_failure("alice", now);
            assert_eq!(throttle.check("alice", now), ThrottleDecision::Allowed);
        }

        throttle.record_failure("alice", now);
        assert!(matches!(
            throttle.check("alice", now),
            ThrottleDecision::Locked { .. }
        ));
    }

    #[test]
    fn lock_expires_and_allows_again() {
        let throttle = throttle();
        let now = Instant::now();
        for _ in 0..3 {
            throttle.record_failure("alice", now);
        }
        let later = now + Duration::from_secs(61);
        assert_eq!(throttle.check("alice", later), ThrottleDecision::Allowed);
    }

    #[test]
    fn success_clears_failures() {
        let throttle = throttle();
        let now = Instant::now();
        throttle.record_failure("alice", now);
        throttle.record_failure("alice", now);
        throttle.record_success("alice");
        throttle.record_failure("alice", now);
        assert_eq!(throttle.check("alice", now), ThrottleDecision::Allowed);
    }

    #[test]
    fn users_are_independent() {
        let throttle = throttle();
        let now = Instant::now();
        for _ in 0..3 {
            throttle.record_failure("alice", now);
        }
        assert_eq!(throttle.check("bob", now), ThrottleDecision::Allowed);
    }
}
