use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub method: String,
    pub max_requests: u64,
    pub window_seconds: u64,
    pub mode: Mode,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Enforce,
    Shadow,
}

impl Config {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.method.is_empty() || self.method == "*" || self.method.len() > 256 {
            return Err("admission method must be a nonempty exact method of at most 256 bytes");
        }
        if self.max_requests == 0 || self.window_seconds == 0 {
            return Err("admission limits must be positive");
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Window {
    last_seconds: u64,
    current: Option<u64>,
    admitted: u64,
}

impl Window {
    pub fn admit(&mut self, config: &Config, seconds: u64) -> bool {
        self.last_seconds = self.last_seconds.max(seconds);
        let window = self.last_seconds / config.window_seconds;
        if self.current != Some(window) {
            self.current = Some(window);
            self.admitted = 0;
        }
        if self.admitted >= config.max_requests {
            return false;
        }
        self.admitted += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        Config {
            method: "eth_getBlockReceipts".into(),
            max_requests: 2,
            window_seconds: 10,
            mode: Mode::Enforce,
        }
    }

    #[test]
    fn counts_first_two_and_resets_at_epoch_boundary() {
        let mut window = Window::default();
        let config = config();
        assert!(window.admit(&config, 10));
        assert!(window.admit(&config, 19));
        assert!(!window.admit(&config, 19));
        assert!(!window.admit(&config, 19));
        assert!(window.admit(&config, 20));
    }

    #[test]
    fn backward_clock_does_not_grant_new_budget() {
        let mut window = Window::default();
        let config = config();
        assert!(window.admit(&config, 20));
        assert!(window.admit(&config, 20));
        assert!(!window.admit(&config, 10));
        assert!(!window.admit(&config, 29));
        assert!(window.admit(&config, 30));
    }

    #[test]
    fn validates_limits_and_exact_method() {
        let mut config = config();
        assert!(config.validate().is_ok());
        config.window_seconds = 0;
        assert!(config.validate().is_err());
        config.window_seconds = 10;
        config.max_requests = 0;
        assert!(config.validate().is_err());
        config.max_requests = 2;
        for method in ["", "*"] {
            config.method = method.into();
            assert!(config.validate().is_err());
        }
        config.method = "x".repeat(257);
        assert!(config.validate().is_err());
    }
}
