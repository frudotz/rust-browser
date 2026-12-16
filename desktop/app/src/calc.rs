//! Sums typed into the command bar: `2 * (3 + 4)` answers 14.

/// The answer to `input`, formatted for showing, if it is a sum: it has to
/// have an operator and come out as a finite number.
pub fn answer(input: &str) -> Option<String> {
    let input = input.trim();
    // The parser recurses once per bracket or minus sign, so a pasted run of
    // thousands of them would overflow the stack and take the app down.
    if input.len() > MAX_INPUT {
        return None;
    }
    // "0.1+0.2" reads as a host name too, but nothing with only digits, dots
    // and operators is a real one: "1.1.1.1" stays an address because it
    // has no operator.
    let only_sum = input
        .chars()
        .all(|c| !c.is_alphabetic() || matches!(c, 'x' | 'X'));
    if crate::url::is_address(input) && !only_sum {
        return None;
    }
    let tokens = tokenize(input)?;
    let has_operator = tokens.iter().enumerate().any(|(index, token)| match token {
        // A leading minus alone, as in "-5", is just a number.
        Token::Op('-') => index > 0,
        Token::Op(_) => true,
        _ => false,
    });
    if !has_operator {
        return None;
    }
    let mut parser = Parser { tokens, at: 0 };
    let value = parser.sum()?;
    (parser.at == parser.tokens.len() && value.is_finite()).then(|| format_number(value))
}

/// The longest input that is looked at as a sum.
const MAX_INPUT: usize = 200;

/// Whether `input` is surely meant as a sum. Dates, phone numbers, sizes and
/// codes such as "2024-01-31", "+1-202-555-0123", "12/31" or "1920x1080"
/// read as sums too, but were more likely typed to be searched for, so their
/// answer is offered below the search instead of taking Enter.
pub fn is_plainly_a_sum(input: &str) -> bool {
    // A leading plus is more likely a phone number's country code.
    let input = input.trim();
    input
        .strip_prefix('+')
        .unwrap_or(input)
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '+' | '*' | '%' | '^' | '(' | '×' | '÷'))
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Token {
    Number(f64),
    Op(char),
    Open,
    Close,
}

fn tokenize(input: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            c if c.is_whitespace() => {
                chars.next();
            }
            '0'..='9' | '.' => {
                let mut number = String::new();
                while let Some(&c) = chars.peek().filter(|c| c.is_ascii_digit() || **c == '.') {
                    number.push(c);
                    chars.next();
                }
                tokens.push(Token::Number(number.parse().ok()?));
            }
            '+' | '-' | '*' | '/' | '%' | '^' => {
                tokens.push(Token::Op(c));
                chars.next();
            }
            'x' | 'X' | '×' => {
                tokens.push(Token::Op('*'));
                chars.next();
            }
            '÷' => {
                tokens.push(Token::Op('/'));
                chars.next();
            }
            '(' => {
                tokens.push(Token::Open);
                chars.next();
            }
            ')' => {
                tokens.push(Token::Close);
                chars.next();
            }
            _ => return None,
        }
    }
    Some(tokens)
}

/// A recursive descent parser: sums of products of powers.
struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.at).copied()
    }

    fn sum(&mut self) -> Option<f64> {
        let mut value = self.product()?;
        while let Some(Token::Op(op @ ('+' | '-'))) = self.peek() {
            self.at += 1;
            let right = self.product()?;
            value = if op == '+' {
                value + right
            } else {
                value - right
            };
        }
        Some(value)
    }

    fn product(&mut self) -> Option<f64> {
        let mut value = self.unary()?;
        while let Some(Token::Op(op @ ('*' | '/' | '%'))) = self.peek() {
            self.at += 1;
            let right = self.unary()?;
            value = match op {
                '*' => value * right,
                '/' => value / right,
                _ => value % right,
            };
        }
        Some(value)
    }

    /// A minus binds looser than a power, so `-2^2` is -4.
    fn unary(&mut self) -> Option<f64> {
        match self.peek() {
            Some(Token::Op('-')) => {
                self.at += 1;
                Some(-self.unary()?)
            }
            Some(Token::Op('+')) => {
                self.at += 1;
                self.unary()
            }
            _ => self.power(),
        }
    }

    /// Powers group from the right: `2^3^2` is 2^9.
    fn power(&mut self) -> Option<f64> {
        let base = self.atom()?;
        if self.peek() == Some(Token::Op('^')) {
            self.at += 1;
            return Some(base.powf(self.unary()?));
        }
        Some(base)
    }

    fn atom(&mut self) -> Option<f64> {
        let token = self.peek()?;
        self.at += 1;
        match token {
            Token::Number(value) => Some(value),
            Token::Open => {
                let value = self.sum()?;
                (self.peek() == Some(Token::Close)).then(|| self.at += 1)?;
                Some(value)
            }
            _ => None,
        }
    }
}

/// A number without float noise: 0.1 + 0.2 shows 0.3, and very large or small
/// ones in scientific notation.
pub fn format_number(value: f64) -> String {
    if value == 0.0 {
        return "0".into();
    }
    let magnitude = value.abs();
    if !(1e-6..1e15).contains(&magnitude) {
        // Twelve significant digits, trailing zeros trimmed.
        let text = format!("{value:.11e}");
        let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        return format!("{mantissa}e{exponent}");
    }
    // Round to twelve significant digits, then drop trailing zeros.
    let decimals = (11 - magnitude.log10().floor() as i32).max(0) as usize;
    let text = format!("{value:.decimals$}");
    let text = if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        &text
    };
    if text == "-0" {
        "0".into()
    } else {
        text.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_are_answered() {
        assert_eq!(answer("40 + 2").as_deref(), Some("42"));
        assert_eq!(answer("2 * (3 + 4)").as_deref(), Some("14"));
        assert_eq!(answer("0.1+0.2").as_deref(), Some("0.3"));
        assert_eq!(answer("2x3.5").as_deref(), Some("7"));
        assert_eq!(answer("10 / 4").as_deref(), Some("2.5"));
        assert_eq!(answer("10 % 3").as_deref(), Some("1"));
        assert_eq!(answer("2^10").as_deref(), Some("1024"));
        assert_eq!(answer("2^3^2").as_deref(), Some("512"));
        assert_eq!(answer("-2^2").as_deref(), Some("-4"));
        assert_eq!(answer("-(3 - 5)").as_deref(), Some("2"));
        assert_eq!(answer("3 x 4").as_deref(), Some("12"));
        assert_eq!(answer("3×4÷2").as_deref(), Some("6"));
        assert_eq!(answer("1 - 3 * 2").as_deref(), Some("-5"));
        assert_eq!(answer("1/3").as_deref(), Some("0.333333333333"));
    }

    #[test]
    fn only_sums_are_answered() {
        for input in [
            "42",
            "-5",
            "1.1.1.1",
            "3.5",
            "hello",
            "1 +",
            "(1 + 2",
            "1 / 0",
            "2 3",
            "",
            "x",
            "a.com/2+3",
            "4x.io",
        ] {
            assert_eq!(answer(input), None, "{input}");
        }
    }

    #[test]
    fn what_looks_like_a_date_or_phone_number_is_not_plainly_a_sum() {
        for input in [
            "2 + 2", "10 - 3", "2*3", "2^8", "(1-2)", "3 x 4", "3×4", "0.1+0.2",
        ] {
            assert!(is_plainly_a_sum(input), "{input}");
        }
        for input in [
            "2024-01-31",
            "555-1234",
            "+1-202-555-0123",
            "12/31",
            "10-3",
            "4x4",
            "1920x1080",
        ] {
            assert!(answer(input).is_some(), "{input}");
            assert!(!is_plainly_a_sum(input), "{input}");
        }
    }

    #[test]
    fn a_pasted_wall_of_brackets_is_not_parsed() {
        assert_eq!(
            answer(&format!("{}1{}", "(".repeat(100_000), ")".repeat(100_000))),
            None
        );
        assert_eq!(answer(&format!("{}1", "-".repeat(100_000))), None);
        assert_eq!(
            answer(&format!("{}1+1{}", "(".repeat(50), ")".repeat(50))).as_deref(),
            Some("2")
        );
    }

    #[test]
    fn numbers_read_without_noise() {
        assert_eq!(format_number(1e20), "1e20");
        assert_eq!(format_number(2.0_f64.powi(60)), "1.15292150461e18");
        assert_eq!(format_number(1.5e-9), "1.5e-9");
        assert_eq!(format_number(123456789012.0), "123456789012");
        assert_eq!(format_number(-0.0), "0");
        assert_eq!(format_number(0.000123), "0.000123");
    }
}
