use reedline::{
    DefaultPrompt, DefaultPromptSegment, Prompt, PromptEditMode, PromptHistorySearch,
};
use std::borrow::Cow;

/// The prompt text is shown verbatim — it may carry its own status colours —
/// and every other part of a prompt is [`DefaultPrompt`]'s: the mode
/// indicator, the multiline marker, the history-search wording. A shell
/// hands each `read_line` its own text and gets `DefaultPrompt`'s behaviour
/// around it, so whatever the prompts built on `DefaultPrompt` alone show,
/// this one shows too, and whatever `DefaultPrompt` learns later arrives
/// without another edit.
pub struct PlainPrompt {
    text: String,
    default: DefaultPrompt,
}

impl PlainPrompt {
    pub fn new(text: String) -> Self {
        PlainPrompt {
            text,
            default: DefaultPrompt::new(DefaultPromptSegment::Empty, DefaultPromptSegment::Empty),
        }
    }
}

impl Prompt for PlainPrompt {
    fn render_prompt_left(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.text)
    }
    fn render_prompt_right(&self) -> Cow<'_, str> {
        self.default.render_prompt_right()
    }
    fn render_prompt_indicator(&self, mode: PromptEditMode) -> Cow<'_, str> {
        self.default.render_prompt_indicator(mode)
    }
    fn render_prompt_multiline_indicator(&self) -> Cow<'_, str> {
        self.default.render_prompt_multiline_indicator()
    }
    fn render_prompt_history_search_indicator(&self, search: PromptHistorySearch) -> Cow<'_, str> {
        self.default
            .render_prompt_history_search_indicator(search)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The history search says what it is doing, as the prompts built on
    /// `DefaultPrompt` do: without it Ctrl+R looks dead — the mode is
    /// entered, the typed keys become the search term, and the screen does
    /// not change until a line matches.
    #[test]
    fn the_history_search_indicator_names_the_mode_and_term() {
        let prompt = PlainPrompt::new(String::new());
        let passing = PromptHistorySearch::new(
            reedline::PromptHistorySearchStatus::Passing,
            "df".to_string(),
        );
        assert_eq!(
            prompt.render_prompt_history_search_indicator(passing),
            "(reverse-search: df) "
        );
        let failing = PromptHistorySearch::new(
            reedline::PromptHistorySearchStatus::Failing,
            "dfx".to_string(),
        );
        assert_eq!(
            prompt.render_prompt_history_search_indicator(failing),
            "(failing reverse-search: dfx) "
        );
    }

    /// Everything but the text is [`DefaultPrompt`]'s, so the mode and
    /// multiline markers match the other prompts, and whatever
    /// `DefaultPrompt` learns later arrives here too.
    #[test]
    fn every_part_but_the_text_is_default_prompts() {
        let prompt = PlainPrompt::new(String::new());
        assert_eq!(prompt.render_prompt_indicator(PromptEditMode::Emacs), "> ");
        assert_eq!(prompt.render_prompt_multiline_indicator(), "::: ");

        // The wording is not copied but delegated, checked against
        // `DefaultPrompt` itself so the two cannot drift apart.
        fn failing(p: &PlainPrompt) -> Cow<'_, str> {
            p.render_prompt_history_search_indicator(PromptHistorySearch::new(
                reedline::PromptHistorySearchStatus::Failing,
                "dfx".to_string(),
            ))
        }
        assert_eq!(
            failing(&prompt),
            failing(&PlainPrompt {
                text: String::new(),
                default: DefaultPrompt::new(
                    DefaultPromptSegment::Empty,
                    DefaultPromptSegment::Empty
                ),
            })
        );
    }
}
