use crate::domain::user::normalize_email;
use crate::error::AppError;
use governor::clock::{Clock, DefaultClock};
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

const ONE_DAY: Duration = Duration::from_secs(24 * 3600);
const GLOBAL_EMAIL_KEY: &str = "global";

type KeyedLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

pub struct RateLimitPolicy {
    limiter: KeyedLimiter,
    clock: DefaultClock,
}

impl RateLimitPolicy {
    pub fn new(max: u32, window: Duration) -> Self {
        let quota = quota_for(max, window);
        Self {
            limiter: RateLimiter::keyed(quota),
            clock: DefaultClock::default(),
        }
    }

    pub fn cleanup(&self) {
        self.limiter.retain_recent();
    }

    pub fn enforce_for_email(&self, client_ip: IpAddr, email: &str) -> Result<(), AppError> {
        self.enforce(format!("{client_ip}|{}", normalize_email(email)))
    }

    pub fn enforce_for_network(&self, client_ip: IpAddr) -> Result<(), AppError> {
        self.enforce(network_key(client_ip))
    }

    pub fn enforce(&self, key: String) -> Result<(), AppError> {
        match self.limiter.check_key(&key) {
            Ok(_) => Ok(()),
            Err(negative) => {
                let wait = negative.wait_time_from(self.clock.now());
                Err(AppError::TooManyRequests {
                    retry_after_secs: wait.as_secs().max(1),
                })
            }
        }
    }
}

fn quota_for(max: u32, window: Duration) -> Quota {
    let burst = NonZeroU32::new(max).unwrap_or(NonZeroU32::MIN);
    let cell = window
        .checked_div(burst.get())
        .filter(|d| !d.is_zero())
        .unwrap_or(Duration::from_secs(1));
    Quota::with_period(cell)
        .unwrap_or_else(|| Quota::per_second(burst))
        .allow_burst(burst)
}

pub struct RateLimiters {
    pub login: RateLimitPolicy,
    pub forgot: RateLimitPolicy,
    pub forgot_ip: RateLimitPolicy,
    pub email_verification: RateLimitPolicy,
    pub refresh: RateLimitPolicy,
    pub oauth_confirmation: RateLimitPolicy,
    pub oauth_token: RateLimitPolicy,
    pub personal_data: RateLimitPolicy,
}

impl RateLimiters {
    pub fn from_config(config: &RateLimitConfig) -> Self {
        Self {
            login: RateLimitPolicy::new(config.login.max, config.login.window),
            forgot: RateLimitPolicy::new(config.forgot.max, config.forgot.window),
            forgot_ip: RateLimitPolicy::new(config.forgot_ip.max, config.forgot_ip.window),
            email_verification: RateLimitPolicy::new(config.forgot.max, config.forgot.window),
            refresh: RateLimitPolicy::new(config.refresh.max, config.refresh.window),
            oauth_confirmation: RateLimitPolicy::new(config.token.max, config.token.window),
            oauth_token: RateLimitPolicy::new(config.token.max, config.token.window),
            personal_data: RateLimitPolicy::new(config.login.max, config.login.window),
        }
    }

    pub fn cleanup(&self) {
        self.login.cleanup();
        self.forgot.cleanup();
        self.forgot_ip.cleanup();
        self.email_verification.cleanup();
        self.refresh.cleanup();
        self.oauth_confirmation.cleanup();
        self.oauth_token.cleanup();
        self.personal_data.cleanup();
    }
}

pub struct EmailQuota {
    per_ip: RateLimitPolicy,
    global: RateLimitPolicy,
}

impl EmailQuota {
    pub fn from_config(config: &EmailQuotaConfig) -> Self {
        Self {
            per_ip: RateLimitPolicy::new(config.per_ip.max, config.per_ip.window),
            global: RateLimitPolicy::new(config.global.max, config.global.window),
        }
    }

    pub fn enforce(&self, client_ip: IpAddr) -> Result<(), AppError> {
        self.per_ip.enforce_for_network(client_ip)?;
        self.global.enforce(GLOBAL_EMAIL_KEY.to_string())
    }

    pub fn cleanup(&self) {
        self.per_ip.cleanup();
        self.global.cleanup();
    }
}

fn network_key(client_ip: IpAddr) -> String {
    match client_ip.to_canonical() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => {
            let [a, b, c, d, ..] = address.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
    }
}

#[derive(Debug, Clone)]
pub struct EmailQuotaConfig {
    pub per_ip: RateLimitRule,
    pub global: RateLimitRule,
}

impl Default for EmailQuotaConfig {
    fn default() -> Self {
        Self {
            per_ip: RateLimitRule {
                max: 10,
                window: ONE_DAY,
            },
            global: RateLimitRule {
                max: 100,
                window: ONE_DAY,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub login: RateLimitRule,
    pub forgot: RateLimitRule,
    pub forgot_ip: RateLimitRule,
    pub refresh: RateLimitRule,
    pub token: RateLimitRule,
}

#[derive(Debug, Clone)]
pub struct RateLimitRule {
    pub max: u32,
    pub window: Duration,
}
