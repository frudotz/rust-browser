//! Class K-Filter content & tracker blocking powered by `adblock` (`adblock-rust`, MPL-2.0).

use adblock::Engine;
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use rb_core::FunctionalClass;

/// Thread-safe EasyList / uBlock Origin filter engine (`FunctionalClass::ClassKFilter`).
pub struct ContentFilter {
    engine: Engine,
    rule_count: usize,
}

impl ContentFilter {
    /// Build a content filter from EasyList / Adblock Plus / uBO filter rules.
    pub fn from_rules<I, S>(rules: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let owned: Vec<String> = rules.into_iter().map(|s| s.as_ref().to_string()).collect();
        let rule_count = owned.len();
        let mut filter_set = FilterSet::new(false);
        filter_set.add_filter_list(owned.join("\n"), ParseOptions::default());
        let engine = Engine::new_with_filter_set(filter_set);
        Self { engine, rule_count }
    }

    /// Empty filter (blocks nothing).
    pub fn empty() -> Self {
        Self::from_rules(std::iter::empty::<&str>())
    }

    pub fn functional_class(&self) -> FunctionalClass {
        FunctionalClass::ClassKFilter
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Returns `true` if the request matches a blocking filter without an overriding exception.
    /// Fails closed (`true`) when rules are active and the URL cannot be parsed by `adblock`.
    pub fn is_blocked(
        &self,
        url: &str,
        source_url: &str,
        request_type: &str,
        method: &str,
    ) -> bool {
        self.try_is_blocked(url, source_url, request_type, method)
            .unwrap_or(true)
    }

    /// Let callers with a different error policy distinguish invalid requests.
    pub fn try_is_blocked(
        &self,
        url: &str,
        source_url: &str,
        request_type: &str,
        method: &str,
    ) -> Result<bool, adblock::request::RequestError> {
        if self.rule_count == 0 {
            return Ok(false);
        }
        let req = Request::new(url, source_url, request_type, method)?;
        Ok(self.engine.check_network_request(&req).should_block())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_matching_easylist_rules_and_allows_clean_urls() {
        let filter = ContentFilter::from_rules([
            "||ads.example.com^",
            "||tracker.test^$third-party",
            "/ads/banner.js",
        ]);
        assert_eq!(filter.functional_class(), FunctionalClass::ClassKFilter);
        assert!(filter.is_blocked(
            "https://ads.example.com/pixel.gif",
            "https://news.example.org/",
            "image",
            "GET",
        ));
        assert!(filter.is_blocked(
            "https://tracker.test/beacon.js",
            "https://site.example.org/",
            "script",
            "GET",
        ));
        assert!(!filter.is_blocked(
            "https://news.example.org/article.html",
            "https://news.example.org/",
            "document",
            "GET",
        ));
    }
}
