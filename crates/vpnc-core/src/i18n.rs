use std::collections::BTreeMap;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use tokio::sync::watch;
use unic_langid::LanguageIdentifier;

pub const EN_FTL: &str = include_str!("../../../locales/en/main.ftl");
pub const FR_FTL: &str = include_str!("../../../locales/fr/main.ftl");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    En,
    Fr,
}

impl Language {
    pub const ALL: &'static [Language] = &[Language::En, Language::Fr];

    pub const fn as_str(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::Fr => "fr",
        }
    }

    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Language::En),
            "fr" => Some(Language::Fr),
            _ => None,
        }
    }
}

pub struct I18n {
    tx: watch::Sender<Language>,
    _rx: watch::Receiver<Language>,
    en: FluentBundle<FluentResource>,
    fr: FluentBundle<FluentResource>,
}

impl I18n {
    pub fn new(language: Language) -> Self {
        let (tx, _rx) = watch::channel(language);
        let en = build_bundle("en", EN_FTL);
        let fr = build_bundle("fr", FR_FTL);
        Self { tx, _rx, en, fr }
    }

    pub fn language(&self) -> Language {
        *self.tx.borrow()
    }

    pub fn set_language(&self, language: Language) {
        self.tx.send_replace(language);
    }

    pub fn subscribe(&self) -> watch::Receiver<Language> {
        self.tx.subscribe()
    }

    pub fn t(&self, key: &str, args: Option<&BTreeMap<String, String>>) -> String {
        let lang = self.language();

        let selected = match lang {
            Language::En => &self.en,
            Language::Fr => &self.fr,
        };

        if let Some(msg) = format_from_bundle(selected, key, args) {
            return msg;
        }

        if lang != Language::En {
            tracing::warn!(
                key = key,
                lang = lang.as_str(),
                "missing i18n key; falling back to en"
            );
            if let Some(msg) = format_from_bundle(&self.en, key, args) {
                return msg;
            }
        }

        tracing::warn!(key = key, lang = "en", "missing i18n key");
        key.to_string()
    }

    pub fn has_key(&self, lang: Language, key: &str) -> bool {
        let bundle = match lang {
            Language::En => &self.en,
            Language::Fr => &self.fr,
        };
        let ftl_id = to_ftl_id(key);
        bundle.has_message(&ftl_id)
    }
}

fn to_ftl_id(key: &str) -> String {
    key.replace('.', "-")
}

fn build_bundle(lang_code: &str, ftl_source: &str) -> FluentBundle<FluentResource> {
    let langid: LanguageIdentifier = lang_code.parse().expect("valid langid");
    let mut bundle = FluentBundle::new_concurrent(vec![langid]);
    bundle.set_use_isolating(false);
    let res = FluentResource::try_new(ftl_source.to_string()).expect("valid FTL resource");
    bundle
        .add_resource(res)
        .expect("no duplicate FTL keys in resource");
    bundle
}

fn format_from_bundle(
    bundle: &FluentBundle<FluentResource>,
    key: &str,
    args: Option<&BTreeMap<String, String>>,
) -> Option<String> {
    let ftl_id = to_ftl_id(key);
    let msg = bundle.get_message(&ftl_id)?;
    let pattern = msg.value()?;

    let mut fluent_args = FluentArgs::new();
    if let Some(map) = args {
        for (k, v) in map {
            fluent_args.set(k.as_str(), FluentValue::from(v.as_str()));
        }
    }

    let mut errors = Vec::new();
    let formatted = bundle.format_pattern(
        pattern,
        if args.is_some() {
            Some(&fluent_args)
        } else {
            None
        },
        &mut errors,
    );
    Some(formatted.into_owned())
}

#[cfg(test)]
fn parse_keys_and_placeholders(
    ftl_source: &str,
) -> BTreeMap<String, std::collections::BTreeSet<String>> {
    use fluent_syntax::ast::{Entry, Expression, InlineExpression, PatternElement};
    use std::collections::BTreeSet;

    fn collect_placeholders(elements: &[PatternElement<&str>], out: &mut BTreeSet<String>) {
        for elem in elements {
            if let PatternElement::Placeable { expression } = elem {
                match expression {
                    Expression::Inline(InlineExpression::VariableReference { id }) => {
                        out.insert(id.name.to_string());
                    }
                    Expression::Select { selector, variants } => {
                        if let InlineExpression::VariableReference { id } = selector {
                            out.insert(id.name.to_string());
                        }
                        for v in variants {
                            collect_placeholders(&v.value.elements, out);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let resource = fluent_syntax::parser::parse(ftl_source).expect("valid FTL syntax");
    let mut map = BTreeMap::new();
    for entry in resource.body {
        if let Entry::Message(msg) = entry {
            let mut vars = BTreeSet::new();
            if let Some(pattern) = msg.value {
                collect_placeholders(&pattern.elements, &mut vars);
            }
            map.insert(msg.id.name.to_string(), vars);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{AppError, ErrorCode};
    use crate::state::ConnectionState;
    use std::collections::BTreeSet;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex as StdMutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[test]
    fn en_and_fr_have_identical_keys_and_placeholders() {
        let en = parse_keys_and_placeholders(EN_FTL);
        let fr = parse_keys_and_placeholders(FR_FTL);

        let en_keys: BTreeSet<&String> = en.keys().collect();
        let fr_keys: BTreeSet<&String> = fr.keys().collect();
        assert_eq!(en_keys, fr_keys, "en and fr key sets must be identical");

        for (key, en_vars) in &en {
            let fr_vars = &fr[key];
            assert_eq!(
                en_vars, fr_vars,
                "placeholders for key {key} differ between en and fr"
            );
        }
    }

    #[test]
    fn every_error_code_and_connection_state_has_key_in_both_languages() {
        let i18n = I18n::new(Language::En);

        for lang in Language::ALL {
            assert!(i18n.has_key(*lang, "app.name"));
            assert!(i18n.has_key(*lang, "app.version"));

            for &code in ErrorCode::ALL {
                let key = code.message_key();
                assert!(
                    i18n.has_key(*lang, &key),
                    "missing key {key} for {}",
                    lang.as_str()
                );
            }

            for &state in ConnectionState::ALL {
                let key = state.i18n_key();
                assert!(
                    i18n.has_key(*lang, &key),
                    "missing key {key} for {}",
                    lang.as_str()
                );
            }
        }
    }

    #[test]
    fn runtime_language_switch_updates_output_and_notifies_watch_subscriber() {
        let i18n = I18n::new(Language::En);
        let mut rx = i18n.subscribe();

        assert_eq!(i18n.t("state.connected", None), "Connected");
        assert_eq!(*rx.borrow(), Language::En);

        i18n.set_language(Language::Fr);
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), Language::Fr);
        assert_eq!(i18n.t("state.connected", None), "Connecté");
    }

    #[derive(Clone, Default)]
    struct CaptureWriter(Arc<StdMutex<Vec<u8>>>);

    struct CaptureGuard(Arc<StdMutex<Vec<u8>>>);

    impl Write for CaptureGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for CaptureWriter {
        type Writer = CaptureGuard;
        fn make_writer(&'a self) -> Self::Writer {
            CaptureGuard(Arc::clone(&self.0))
        }
    }

    #[test]
    fn missing_key_falls_back_to_en_and_logs_warning() {
        let mut i18n = I18n::new(Language::Fr);
        let extra =
            FluentResource::try_new("test-only_en = English fallback value\n".into()).unwrap();
        i18n.en.add_resource(extra).unwrap();

        let captured = CaptureWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(captured.clone())
            .with_ansi(false)
            .finish();

        let value = tracing::subscriber::with_default(subscriber, || i18n.t("test.only_en", None));

        assert_eq!(value, "English fallback value");
        let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("WARN"), "expected WARN log, got: {logs}");
        assert!(logs.contains("test.only_en"), "expected key in log: {logs}");
    }

    #[test]
    fn error_engine_crashed_differs_between_en_and_fr() {
        let i18n = I18n::new(Language::En);
        let err = AppError::new(ErrorCode::EngineCrashed);

        let en_msg = err.localized(&i18n);
        i18n.set_language(Language::Fr);
        let fr_msg = err.localized(&i18n);

        assert_ne!(en_msg, fr_msg);
        assert!(!en_msg.is_empty());
        assert!(!fr_msg.is_empty());
    }
}
