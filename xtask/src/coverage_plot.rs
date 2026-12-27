/*
 * @file coverage_plot.rs
 * @brief Draws the positions that a campaign saw over its executions.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Draws the positions that a campaign saw over its executions.
//!
//! It reads the log of a campaign, which `docs/output-directory.md` specifies,
//! and writes an SVG by hand. The same log always gives the same file: the
//! times of the log are not used.

use std::fmt::Write as _;
use std::path::Path;

use serde_json::Value;

/// @brief How the command is used.
const USAGE: &str = "usage: cargo xtask coverage-plot EVENTS SVG";

/// @brief Width of the picture.
const WIDTH: u64 = 720;

/// @brief Height of the picture.
const HEIGHT: u64 = 360;

/// @brief Left side of the plot.
const LEFT: u64 = 56;

/// @brief Right side of the plot.
const RIGHT: u64 = 690;

/// @brief Upper side of the plot.
const TOP: u64 = 64;

/// @brief Lower side of the plot.
const BOTTOM: u64 = 304;

/// @brief What the picture needs of a log.
#[derive(Debug, Default, PartialEq, Eq)]
struct Campaign {
    /// @brief The seed of the campaign.
    seed: String,
    /// @brief Positions of the map, without the one that is no guard.
    guards: u64,
    /// @brief Executions of the campaign, or of the last event.
    executions: u64,
    /// @brief The execution of each change, and the positions seen from it on.
    steps: Vec<(u64, u64)>,
    /// @brief The execution of the first finding that was saved.
    finding: Option<u64>,
}

/// @brief Runs `cargo xtask coverage-plot`.
///
/// @param args Arguments after the subcommand: the log and the new file.
///
/// @return Nothing.
///
/// @retval `Err(_)` The log cannot be read or has no coverage, or the picture
/// cannot be written.
pub fn run(args: &[String]) -> Result<(), String> {
    let [events, picture] = args else {
        return Err(USAGE.to_owned());
    };
    let text = std::fs::read_to_string(events).map_err(|error| format!("{events}: {error}"))?;
    let campaign = read(&text).map_err(|message| format!("{events}: {message}"))?;
    std::fs::write(Path::new(picture), draw(&campaign))
        .map_err(|error| format!("{picture}: {error}"))?;
    println!("coverage-plot: written to {picture}");
    Ok(())
}

/// @brief Reads the log of a campaign.
///
/// @param text The lines of the log.
///
/// @return What the picture needs.
///
/// @retval `Err(_)` A line is not an event, or the campaign has no coverage.
fn read(text: &str) -> Result<Campaign, String> {
    // A campaign that was killed can leave half a line at the end.
    let whole = text.rfind('\n').map_or("", |end| &text[..end]);
    let mut campaign = Campaign::default();
    for (number, line) in (1..).zip(whole.lines()) {
        let event: Value =
            serde_json::from_str(line).map_err(|error| format!("line {number}: {error}"))?;
        if event["schema"] != "splicefuzz.event/1" {
            return Err(format!("line {number}: not an event of a campaign"));
        }
        let missing = || format!("line {number}: a field is missing");
        let coverage = &event["coverage"];
        let (execution, positions) = match event["event"].as_str() {
            Some("started") => {
                // It is a string or a number, and is printed as it is.
                let digits = |seed: &str| seed.bytes().all(|byte| byte.is_ascii_digit());
                let seed = event["seed"].to_string();
                seed.trim_matches('"').clone_into(&mut campaign.seed);
                if !digits(&campaign.seed) {
                    return Err(missing());
                }
                let positions = coverage["map_len"].as_u64();
                let positions = positions.ok_or("the campaign has no coverage")?;
                campaign.guards = positions.saturating_sub(1);
                continue;
            }
            Some("finding_saved") => {
                let execution = event["execution"].as_u64().ok_or_else(missing)?;
                campaign.finding = campaign.finding.or(Some(execution));
                continue;
            }
            Some("entry_added" | "entry_calibrated") => (&event["execution"], &event["positions"]),
            Some("progress" | "finished") => (&event["executions"], &coverage["positions"]),
            _ => continue,
        };
        let execution = execution.as_u64().ok_or_else(missing)?;
        let positions = positions.as_u64().ok_or_else(missing)?;
        campaign.executions = campaign.executions.max(execution);
        if campaign.steps.last().is_none_or(|last| last.1 != positions) {
            campaign.steps.push((execution, positions));
        }
    }
    if campaign.steps.is_empty() {
        return Err("the campaign has no coverage".to_owned());
    }
    Ok(campaign)
}

/// @brief Chooses a distance between lines that is easy to read.
///
/// @param maximum The largest value.
///
/// @return 1, 2 or 5 and zeros, so that there are at most five lines.
fn distance(maximum: u64) -> u64 {
    let mut power = 1_u64;
    loop {
        for step in [1, 2, 5] {
            let step = power.saturating_mul(step);
            if maximum / step <= 5 {
                return step;
            }
        }
        power = power.saturating_mul(10);
    }
}

/// @brief Writes a number with a space between the thousands.
///
/// @param number The number.
///
/// @return Its digits.
fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut text = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            text.push(' ');
        }
        text.push(digit);
    }
    text
}

/// @brief Draws a campaign.
///
/// @param campaign What the log says.
///
/// @return The SVG.
fn draw(campaign: &Campaign) -> String {
    let across = campaign.executions.max(1);
    let up = campaign.guards.max(1);
    // Tenths of a unit are enough, and whole numbers give the same text on
    // every machine.
    let tenths = |value: u64| format!("{}.{}", value / 10, value % 10);
    let scaled = |value: u64, maximum: u64, length: u64| {
        let value = u128::from(value.min(maximum)) * u128::from(length) * 10 / u128::from(maximum);
        u64::try_from(value).unwrap_or(length * 10)
    };
    let x = |execution| tenths(LEFT * 10 + scaled(execution, across, RIGHT - LEFT));
    let y = |positions| tenths(BOTTOM * 10 - scaled(positions, up, BOTTOM - TOP));

    let mut svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {WIDTH} {HEIGHT}\" \
         width=\"{WIDTH}\" height=\"{HEIGHT}\" role=\"img\" \
         font-family=\"sans-serif\" font-size=\"12\" fill=\"#52514e\">\n\
         <title>Positions seen over executions, seed {seed}</title>\n\
         <rect width=\"{WIDTH}\" height=\"{HEIGHT}\" fill=\"#ffffff\"/>\n\
         <text x=\"{LEFT}\" y=\"26\" font-size=\"15\" fill=\"#0b0b0b\">\
         Positions seen over executions</text>\n\
         <text x=\"{LEFT}\" y=\"45\">seed {seed}, {guards} guards in the target</text>\n",
        seed = campaign.seed,
        guards = grouped(campaign.guards),
    );
    let mut line = |text: std::fmt::Arguments<'_>| {
        // Writing to a string does not fail.
        let _ = writeln!(svg, "{text}");
    };
    let step = distance(up);
    for value in (0..=up / step).map(|index| index * step) {
        let at = y(value);
        let color = if value == 0 { "#8a8984" } else { "#e4e3df" };
        line(format_args!(
            "<path d=\"M{LEFT} {at}H{RIGHT}\" stroke=\"{color}\"/>\n\
             <text x=\"{}\" y=\"{at}\" dy=\"4\" text-anchor=\"end\">{}</text>",
            LEFT - 8,
            grouped(value)
        ));
    }
    let step = distance(across);
    for value in (0..=across / step).map(|index| index * step) {
        line(format_args!(
            "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\">{}</text>",
            x(value),
            BOTTOM + 18,
            grouped(value)
        ));
    }
    line(format_args!(
        "<text x=\"{RIGHT}\" y=\"{}\" text-anchor=\"end\">executions</text>",
        BOTTOM + 38
    ));
    if let Some(finding) = campaign.finding {
        let at = x(finding);
        // The text goes to the side that has room for it.
        let (anchor, dx) = if finding > across / 2 {
            ("end", "-6")
        } else {
            ("start", "6")
        };
        line(format_args!(
            "<path d=\"M{at} {TOP}V{BOTTOM}\" stroke=\"#d03b3b\" stroke-dasharray=\"4 3\"/>\n\
             <text x=\"{at}\" y=\"{}\" dx=\"{dx}\" text-anchor=\"{anchor}\" \
             fill=\"#0b0b0b\">first finding, execution {}</text>",
            BOTTOM - 10,
            grouped(finding)
        ));
    }
    let mut path = String::new();
    for (index, (execution, positions)) in campaign.steps.iter().enumerate() {
        let _ = if index == 0 {
            write!(path, "M{} {}", x(*execution), y(*positions))
        } else {
            write!(path, "H{}V{}", x(*execution), y(*positions))
        };
    }
    line(format_args!(
        "<path d=\"{path}H{RIGHT}\" fill=\"none\" stroke=\"#2a78d6\" stroke-width=\"2\"/>\n</svg>"
    ));
    svg
}
