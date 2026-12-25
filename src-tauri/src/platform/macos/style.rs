//! PIUI's colours for the few surfaces that have to be native. The values match
//! `src/styles/theme-dark.css` and `theme-light.css`.
use objc2::MainThreadOnly;
use objc2::rc::Retained;
use objc2_app_kit::{
    NSAppearance, NSAppearanceNameAqua, NSAppearanceNameDarkAqua, NSBox, NSBoxType, NSButton,
    NSColor, NSFont, NSFontWeight, NSFontWeightSemibold, NSTextField, NSTitlePosition, NSView,
};
use objc2_foundation::{MainThreadMarker, NSRect, NSString};

#[derive(Clone, Copy)]
pub(super) struct Palette {
    pub(super) surface: u32,
    pub(super) field: u32,
    pub(super) border: u32,
    pub(super) text: u32,
    pub(super) muted: u32,
    pub(super) primary: u32,
    pub(super) primary_on: u32,
    dark: bool,
}

impl Palette {
    pub(super) const fn new(dark: bool) -> Self {
        if dark {
            Self {
                surface: 0x171b18,
                field: 0x0f1210,
                border: 0x667064,
                text: 0xf3f6f2,
                muted: 0xa9b1a7,
                primary: 0xf3f6f2,
                primary_on: 0x111411,
                dark,
            }
        } else {
            Self {
                surface: 0xffffff,
                field: 0xf8faf6,
                border: 0x6d786a,
                text: 0x171a17,
                muted: 0x586157,
                primary: 0x171a17,
                primary_on: 0xffffff,
                dark,
            }
        }
    }

    pub(super) fn appearance(&self) -> Option<Retained<NSAppearance>> {
        // SAFETY: Both names are constants that AppKit defines for its lifetime.
        let name = unsafe {
            if self.dark {
                NSAppearanceNameDarkAqua
            } else {
                NSAppearanceNameAqua
            }
        };
        NSAppearance::appearanceNamed(name)
    }
}

pub(super) fn colour(rgb: u32) -> Retained<NSColor> {
    let channel = |shift: u32| f64::from((rgb >> shift) & 0xff) / 255.0;
    NSColor::colorWithSRGBRed_green_blue_alpha(channel(16), channel(8), channel(0), 1.0)
}

/// A rounded, filled rectangle to sit behind a borderless control.
pub(super) fn backdrop(
    mtm: MainThreadMarker,
    frame: NSRect,
    fill: u32,
    border: u32,
) -> Retained<NSBox> {
    let backdrop = NSBox::initWithFrame(NSBox::alloc(mtm), frame);
    backdrop.setBoxType(NSBoxType::Custom);
    backdrop.setTitlePosition(NSTitlePosition::NoTitle);
    backdrop.setCornerRadius(10.0);
    backdrop.setBorderWidth(1.0);
    backdrop.setBorderColor(&colour(border));
    backdrop.setFillColor(&colour(fill));
    backdrop
}

pub(super) fn text(field: &NSTextField, size: f64, semibold: bool, rgb: u32) {
    // SAFETY: The weight is a constant that AppKit defines for its lifetime.
    let weight: NSFontWeight = if semibold {
        unsafe { NSFontWeightSemibold }
    } else {
        0.0
    };
    field.setFont(Some(&NSFont::systemFontOfSize_weight(size, weight)));
    field.setTextColor(Some(&colour(rgb)));
}

/// Draws a button as PIUI does: its own fill and text, no system bezel.
pub(super) fn button(
    mtm: MainThreadMarker,
    parent: &NSView,
    title: &str,
    frame: NSRect,
    (fill, border, label): (u32, u32, u32),
) -> (Retained<NSButton>, Retained<NSBox>) {
    let shape = backdrop(mtm, frame, fill, border);
    // SAFETY: The caller installs the target and action once its controller exists.
    let button = unsafe {
        NSButton::buttonWithTitle_target_action(&NSString::from_str(title), None, None, mtm)
    };
    button.setFrame(frame);
    button.setBordered(false);
    button.setFont(Some(&NSFont::systemFontOfSize_weight(14.0, unsafe {
        NSFontWeightSemibold
    })));
    button.setContentTintColor(Some(&colour(label)));
    parent.addSubview(&shape);
    parent.addSubview(&button);
    (button, shape)
}
