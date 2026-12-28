use tao::window::Window;

#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub type DioxusMenu = muda::Menu;
#[cfg(any(target_os = "ios", target_os = "android"))]
pub type DioxusMenu = ();

/// Initializes the menu bar for the window.
#[allow(unused)]
pub fn init_menu_bar(menu: &DioxusMenu, window: &Window) {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        desktop_platforms::init_menu_bar(menu, window);
    }
}

/// The words of the default menu bar: the titles of its two menus and one word for each item.
///
/// The caller gives words and nothing else. Which items there are, their order, what they do
/// and their shortcuts are fixed in this file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuTexts {
    /// The title of the menu of the window.
    pub window: String,
    /// The title of the menu with the paste item.
    pub edit: String,
    /// The item that makes the window fill the screen, and back.
    pub fullscreen: String,
    /// The item that hides the app.
    pub hide: String,
    /// The item that hides every other app.
    pub hide_others: String,
    /// The item that shows the hidden apps again.
    pub show_all: String,
    /// The item that makes the window as large as it can be ("Zoom" on macOS).
    pub maximize: String,
    /// The item that minimizes the window.
    pub minimize: String,
    /// The item that closes the window.
    pub close_window: String,
    /// The item that quits the app.
    pub quit: String,
    /// The item that undoes the last edit.
    pub undo: String,
    /// The item that does an undone edit again.
    pub redo: String,
    /// The item that cuts the selected text.
    pub cut: String,
    /// The item that copies the selected text.
    pub copy: String,
    /// The item that pastes text.
    pub paste: String,
    /// The item that selects the whole text.
    pub select_all: String,
}

impl Default for MenuTexts {
    /// The English words `muda` gives these items on macOS, but for "Hide" and "Quit": there `muda`
    /// adds the name of the app, which this file does not know.
    fn default() -> Self {
        Self {
            window: "Window".to_owned(),
            edit: "Edit".to_owned(),
            fullscreen: "Toggle Full Screen".to_owned(),
            hide: "Hide".to_owned(),
            hide_others: "Hide Others".to_owned(),
            show_all: "Show All".to_owned(),
            maximize: "Zoom".to_owned(),
            minimize: "Minimize".to_owned(),
            close_window: "Close Window".to_owned(),
            quit: "Quit".to_owned(),
            undo: "Undo".to_owned(),
            redo: "Redo".to_owned(),
            cut: "Cut".to_owned(),
            copy: "Copy".to_owned(),
            paste: "Paste".to_owned(),
            select_all: "Select All".to_owned(),
        }
    }
}

/// One row of a menu of the default menu bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Separator,
    Fullscreen,
    Hide,
    HideOthers,
    ShowAll,
    Maximize,
    Minimize,
    CloseWindow,
    Quit,
    Undo,
    Redo,
    Cut,
    Copy,
    Paste,
    SelectAll,
}

/// The rows of the menu of the window, in their order.
const WINDOW_ROWS: &[Row] = &[
    Row::Fullscreen,
    Row::Separator,
    Row::Hide,
    Row::HideOthers,
    Row::ShowAll,
    Row::Maximize,
    Row::Minimize,
    Row::CloseWindow,
    Row::Separator,
    Row::Quit,
];

/// The rows of the menu with the paste item, in their order.
const EDIT_ROWS: &[Row] = &[
    Row::Undo,
    Row::Redo,
    Row::Separator,
    Row::Cut,
    Row::Copy,
    Row::Paste,
    Row::Separator,
    Row::SelectAll,
];

impl Row {
    /// The word of this row in `texts`; `None` for a line, which has none.
    fn text(self, texts: &MenuTexts) -> Option<&str> {
        let text = match self {
            Row::Separator => return None,
            Row::Fullscreen => &texts.fullscreen,
            Row::Hide => &texts.hide,
            Row::HideOthers => &texts.hide_others,
            Row::ShowAll => &texts.show_all,
            Row::Maximize => &texts.maximize,
            Row::Minimize => &texts.minimize,
            Row::CloseWindow => &texts.close_window,
            Row::Quit => &texts.quit,
            Row::Undo => &texts.undo,
            Row::Redo => &texts.redo,
            Row::Cut => &texts.cut,
            Row::Copy => &texts.copy,
            Row::Paste => &texts.paste,
            Row::SelectAll => &texts.select_all,
        };
        Some(text)
    }
}

/// One menu of the default menu bar: its title and its rows, each with its word.
struct MenuPlan<'t> {
    title: &'t str,
    rows: Vec<(Row, Option<&'t str>)>,
}

/// The default menu bar as data: the menu of the window, then the menu with the paste item.
/// [`default_menu_bar`] builds the menus from it and [`rename_default_menu_bar`] names them again.
fn plan(texts: &MenuTexts) -> [MenuPlan<'_>; 2] {
    let menu = |title, rows: &[Row]| MenuPlan {
        title,
        rows: rows.iter().map(|row| (*row, row.text(texts))).collect(),
    };
    [
        menu(texts.window.as_str(), WINDOW_ROWS),
        menu(texts.edit.as_str(), EDIT_ROWS),
    ]
}

/// Creates the default menu bar, with the words of `texts`.
/// > Note: The default menu bar enables macOS shortcuts like cut/copy/paste.
/// > The menu bar differs per platform because of constraints introduced
/// > by [`MenuItem`](muda::MenuItem).
#[allow(unused)]
pub(crate) fn default_menu_bar(texts: &MenuTexts) -> DioxusMenu {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        desktop_platforms::default_menu_bar(texts)
    }
}

/// Gives the items of `menu`, which [`default_menu_bar`] made, the words of `texts`. No item is
/// added, removed or replaced.
#[allow(unused)]
pub(crate) fn rename_default_menu_bar(menu: &DioxusMenu, texts: &MenuTexts) {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        desktop_platforms::rename_default_menu_bar(menu, texts);
    }
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
mod desktop_platforms {
    use super::*;
    use muda::{Menu, PredefinedMenuItem, Submenu};

    #[allow(unused)]
    pub fn init_menu_bar(menu: &Menu, window: &Window) {
        #[cfg(target_os = "windows")]
        unsafe {
            use tao::platform::windows::WindowExtWindows;
            menu.init_for_hwnd(window.hwnd());
        }

        #[cfg(target_os = "linux")]
        {
            use tao::platform::unix::WindowExtUnix;
            menu.init_for_gtk_window(window.gtk_window(), window.default_vbox())
                .unwrap();
        }

        #[cfg(target_os = "macos")]
        {
            use tao::platform::macos::WindowExtMacOS;
            menu.init_for_nsapp();
        }
    }

    pub(super) fn item(row: Row, text: Option<&str>) -> PredefinedMenuItem {
        match row {
            Row::Separator => PredefinedMenuItem::separator(),
            Row::Fullscreen => PredefinedMenuItem::fullscreen(text),
            Row::Hide => PredefinedMenuItem::hide(text),
            Row::HideOthers => PredefinedMenuItem::hide_others(text),
            Row::ShowAll => PredefinedMenuItem::show_all(text),
            Row::Maximize => PredefinedMenuItem::maximize(text),
            Row::Minimize => PredefinedMenuItem::minimize(text),
            Row::CloseWindow => PredefinedMenuItem::close_window(text),
            Row::Quit => PredefinedMenuItem::quit(text),
            Row::Undo => PredefinedMenuItem::undo(text),
            Row::Redo => PredefinedMenuItem::redo(text),
            Row::Cut => PredefinedMenuItem::cut(text),
            Row::Copy => PredefinedMenuItem::copy(text),
            Row::Paste => PredefinedMenuItem::paste(text),
            Row::SelectAll => PredefinedMenuItem::select_all(text),
        }
    }

    pub fn default_menu_bar(texts: &MenuTexts) -> Menu {
        let menu = Menu::new();
        // since it is uncommon on windows to have an "application menu"
        // we add a "window" menu to be more consistent across platforms with the standard menu
        let [window_menu, edit_menu] = plan(texts).map(|planned| {
            let submenu = Submenu::new(planned.title, true);
            for (row, text) in planned.rows {
                submenu.append(&item(row, text)).unwrap();
            }
            submenu
        });

        menu.append_items(&[&window_menu, &edit_menu]).unwrap();

        #[cfg(target_os = "macos")]
        {
            window_menu.set_as_windows_menu_for_nsapp();
        }

        menu
    }

    pub fn rename_default_menu_bar(menu: &Menu, texts: &MenuTexts) {
        for (kind, planned) in menu.items().iter().zip(plan(texts)) {
            let Some(submenu) = kind.as_submenu() else {
                continue;
            };
            submenu.set_text(planned.title);
            for (kind, (_, text)) in submenu.items().iter().zip(planned.rows) {
                if let (Some(item), Some(text)) = (kind.as_predefined_menuitem(), text) {
                    item.set_text(text);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Words that are all different, each the name of its own field.
    fn field_names() -> MenuTexts {
        MenuTexts {
            window: "window".to_owned(),
            edit: "edit".to_owned(),
            fullscreen: "fullscreen".to_owned(),
            hide: "hide".to_owned(),
            hide_others: "hide_others".to_owned(),
            show_all: "show_all".to_owned(),
            maximize: "maximize".to_owned(),
            minimize: "minimize".to_owned(),
            close_window: "close_window".to_owned(),
            quit: "quit".to_owned(),
            undo: "undo".to_owned(),
            redo: "redo".to_owned(),
            cut: "cut".to_owned(),
            copy: "copy".to_owned(),
            paste: "paste".to_owned(),
            select_all: "select_all".to_owned(),
        }
    }

    #[test]
    fn the_menu_bar_holds_the_reviewed_rows_and_each_word_names_its_own_item() {
        let texts = field_names();
        let [window, edit] = plan(&texts);
        assert_eq!(window.title, "window");
        assert_eq!(
            window.rows,
            [
                (Row::Fullscreen, Some("fullscreen")),
                (Row::Separator, None),
                (Row::Hide, Some("hide")),
                (Row::HideOthers, Some("hide_others")),
                (Row::ShowAll, Some("show_all")),
                (Row::Maximize, Some("maximize")),
                (Row::Minimize, Some("minimize")),
                (Row::CloseWindow, Some("close_window")),
                (Row::Separator, None),
                (Row::Quit, Some("quit")),
            ]
        );
        assert_eq!(edit.title, "edit");
        assert_eq!(
            edit.rows,
            [
                (Row::Undo, Some("undo")),
                (Row::Redo, Some("redo")),
                (Row::Separator, None),
                (Row::Cut, Some("cut")),
                (Row::Copy, Some("copy")),
                (Row::Paste, Some("paste")),
                (Row::Separator, None),
                (Row::SelectAll, Some("select_all")),
            ]
        );
    }

    /// Every row, once.
    #[cfg(target_os = "linux")]
    const EVERY_ROW: [(Row, &str); 15] = [
        (Row::Separator, ""),
        (Row::Fullscreen, "Toggle Full Screen"),
        (Row::Hide, "Hide"),
        (Row::HideOthers, "Hide Others"),
        (Row::ShowAll, "Show All"),
        (Row::Maximize, "Maximize"),
        (Row::Minimize, "Minimize"),
        (Row::CloseWindow, "Close Window"),
        (Row::Quit, "Quit"),
        (Row::Undo, "Undo"),
        (Row::Redo, "Redo"),
        (Row::Cut, "Cut"),
        (Row::Copy, "Copy"),
        (Row::Paste, "Paste"),
        (Row::SelectAll, "Select All"),
    ];

    /// Without a word of the caller an item says what it does in the words of `muda`, so a row
    /// that builds the item of another action is seen. On Linux an item is plain data until a
    /// window takes the menu; macOS makes items on the main thread only, which a test is not.
    #[cfg(target_os = "linux")]
    #[test]
    fn each_row_builds_the_item_of_its_own_action() {
        for (row, own_word) in EVERY_ROW {
            let word = desktop_platforms::item(row, None).text().replace('&', "");
            assert_eq!(word, own_word, "{row:?}");
        }
    }

    /// The id and the word of each menu and of each item under it, from the top.
    #[cfg(target_os = "linux")]
    fn ids_and_words(menu: &DioxusMenu) -> (Vec<muda::MenuId>, Vec<String>) {
        let mut entries = Vec::new();
        for kind in menu.items() {
            let submenu = kind.as_submenu().expect("a menu of the bar");
            entries.push((submenu.id().clone(), submenu.text()));
            for kind in submenu.items() {
                let item = kind.as_predefined_menuitem().expect("a predefined item");
                entries.push((item.id().clone(), item.text()));
            }
        }
        entries.into_iter().unzip()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn other_words_rename_the_same_items_and_add_none() {
        let menu = default_menu_bar(&MenuTexts::default());
        let (ids, before) = ids_and_words(&menu);
        assert_eq!(before.first().map(String::as_str), Some("Window"));

        rename_default_menu_bar(&menu, &field_names());

        let (ids_after, words) = ids_and_words(&menu);
        assert_eq!(ids_after, ids);
        assert_eq!(
            words,
            [
                "window", "fullscreen", "", "hide", "hide_others", "show_all", "maximize",
                "minimize", "close_window", "", "quit", "edit", "undo", "redo", "", "cut", "copy",
                "paste", "", "select_all",
            ]
        );
    }
}
