// Offline test helper only. The parent owns the CDP pipe and supplies synthetic flags.
use std::io::{self, BufRead};
fn main() {
    let mut frozen = [false; 20];
    for message in io::stdin().lock().lines().map_while(Result::ok) {
        let words: Vec<_> = message.split_ascii_whitespace().collect();
        match words.as_slice() {
            ["pressure", id, visible, protected] => {
                let i: usize = id.parse().unwrap();
                if i < frozen.len() && *visible == "hidden" && *protected == "no" && !frozen[i] {
                    frozen[i] = true;
                    println!("freeze {i}");
                } else {
                    println!("keep");
                }
            }
            ["resume", id] => {
                let i: usize = id.parse().unwrap();
                if i < frozen.len() && frozen[i] {
                    frozen[i] = false;
                    println!("resume {i}");
                } else {
                    println!("keep");
                }
            }
            _ => println!("deny"),
        }
    }
}
