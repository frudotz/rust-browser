//! `orbit mcp`: an MCP server on stdin and stdout, for an agent to start.
//!
//! It holds no state of its own. It lists [`crate::tools`], and passes each
//! call on to Orbit over one connection that lasts as long as the agent's
//! session: the agent's window is that connection's, and goes when it does.
//! Orbit is reached on the first call, not at start, so an agent can start
//! before Orbit does.
//!
//! MCP over stdio is JSON-RPC 2.0, one message per line. Calls may overlap,
//! so each runs on a thread of its own and answers when it is done.

use std::{
    io::{BufRead, Write},
    path::PathBuf,
    sync::{Arc, Mutex},
    thread::JoinHandle,
};

use serde_json::{json, Value};

use crate::{
    client::Client,
    protocol::{code, Error},
    tools::{self, INSTRUCTIONS, TOOLS},
};

/// The MCP versions this server speaks, newest first. A client asking for
/// another is answered with the newest, as the specification says.
pub const VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

/// Who the agent is, from `initialize`, for Orbit to show.
#[derive(Clone)]
struct Agent {
    name: String,
    version: String,
}

struct Server<W> {
    socket: PathBuf,
    output: Mutex<W>,
    agent: Mutex<Agent>,
    orbit: Mutex<Orbit>,
}

/// The connection to Orbit, if there is one.
#[derive(Default)]
struct Orbit {
    client: Option<Arc<Client>>,
    /// The agent is gone and the connection was hung up on, or is about to
    /// be. No call makes another, which nobody would be left to close.
    leaving: bool,
}

/// Serves MCP on `input` and `output` until `input` ends, reaching Orbit at
/// `socket`.
pub fn serve<R: BufRead, W: Write + Send + 'static>(socket: PathBuf, input: R, output: W) {
    let server = Arc::new(Server {
        socket,
        output: Mutex::new(output),
        agent: Mutex::new(Agent {
            name: "An agent".into(),
            version: String::new(),
        }),
        orbit: Mutex::default(),
    });
    let mut calls: Vec<JoinHandle<()>> = Vec::new();
    for line in input.lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(call) = server.receive(&line) {
            calls.push(call);
        }
        calls.retain(|call| !call.is_finished());
    }
    // The agent has stopped sending. Calls already on their way get a moment
    // to finish, since an agent may close its end as soon as it has asked.
    // Then hanging up tells Orbit, and ends any call still waiting, such as
    // a question to a person who isn't there.
    let grace = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while calls.iter().any(|call| !call.is_finished()) && std::time::Instant::now() < grace {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    server.hang_up();
    for call in calls {
        call.join().ok();
    }
}

impl<W: Write + Send + 'static> Server<W> {
    /// Handles one message. A tool call runs on a thread of its own, which is
    /// returned.
    fn receive(self: &Arc<Self>, line: &str) -> Option<JoinHandle<()>> {
        let Ok(message) = serde_json::from_str::<Value>(line) else {
            self.fail(Value::Null, PARSE_ERROR, "That isn't JSON.");
            return None;
        };
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            // A response to a request of ours; this server sends none.
            if !message.is_object() {
                self.fail(Value::Null, INVALID_REQUEST, "A message must be an object.");
            }
            return None;
        };
        // A notification (`notifications/initialized`, `…/cancelled`) needs
        // no answer, and none of them needs anything done.
        let id = message.get("id")?.clone();
        let params = message.get("params").cloned().unwrap_or(json!({}));
        match method {
            "initialize" => self.answer(id, self.initialize(&params)),
            "ping" => self.answer(id, json!({})),
            "tools/list" => self.answer(
                id,
                json!({ "tools": TOOLS.iter().map(tools::Tool::to_mcp).collect::<Vec<_>>() }),
            ),
            "tools/call" => {
                let server = self.clone();
                return std::thread::Builder::new()
                    .name("orbit-tool-call".into())
                    .spawn(move || server.call_tool(id, &params))
                    .ok();
            }
            _ => self.fail(
                id,
                METHOD_NOT_FOUND,
                &format!("There is no method {method}."),
            ),
        }
        None
    }

    fn initialize(&self, params: &Value) -> Value {
        if let Some(info) = params.get("clientInfo") {
            let read = |key: &str| info.get(key).and_then(Value::as_str).map(str::to_string);
            let mut agent = self.agent.lock().unwrap();
            if let Some(name) = read("title").or_else(|| read("name")) {
                agent.name = name;
            }
            agent.version = read("version").unwrap_or_default();
        }
        let asked = params.get("protocolVersion").and_then(Value::as_str);
        let version = asked
            .filter(|asked| VERSIONS.contains(asked))
            .unwrap_or(VERSIONS[0]);
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": {
                "name": "orbit",
                "title": "Orbit",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "instructions": INSTRUCTIONS,
        })
    }

    fn call_tool(&self, id: Value, params: &Value) {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let Some(tool) = tools::find(name) else {
            self.fail(
                id,
                INVALID_PARAMS,
                &format!("There is no tool called {name:?}."),
            );
            return;
        };
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(arguments @ Value::Object(_)) => arguments.clone(),
            Some(_) => {
                self.fail(id, INVALID_PARAMS, "A tool's arguments must be an object.");
                return;
            }
        };
        let outcome = self
            .orbit()
            .and_then(|orbit| orbit.call(tool.name, arguments, tool.timeout()));
        let result = match outcome {
            Ok(value) => json!({ "content": content(&value), "isError": false }),
            Err(error) => json!({
                "content": [{ "type": "text", "text": describe(&error) }],
                "isError": true,
            }),
        };
        self.answer(id, result);
    }

    /// The connection to Orbit, made or made again if it went away.
    fn orbit(&self) -> Result<Arc<Client>, Error> {
        let mut orbit = self.orbit.lock().unwrap();
        if orbit.leaving {
            return Err(Error::new(code::FAILED, "The agent's session has ended."));
        }
        if let Some(client) = orbit.client.as_ref().filter(|client| client.is_open()) {
            return Ok(client.clone());
        }
        let agent = self.agent.lock().unwrap().clone();
        let client = Arc::new(Client::connect(&self.socket, &agent.name, &agent.version)?);
        orbit.client = Some(client.clone());
        Ok(client)
    }

    /// Hangs up on Orbit for good. Calls still waiting for an answer fail at
    /// once, and a call that hasn't reached Orbit yet doesn't connect again:
    /// both are decided under the one lock, so no connection is made after
    /// this that would be left open.
    fn hang_up(&self) {
        let mut orbit = self.orbit.lock().unwrap();
        orbit.leaving = true;
        if let Some(client) = orbit.client.take() {
            client.close();
        }
    }

    fn answer(&self, id: Value, result: Value) {
        self.send(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    }

    fn fail(&self, id: Value, code: i64, message: &str) {
        self.send(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message },
        }));
    }

    fn send(&self, message: Value) {
        let mut output = self.output.lock().unwrap();
        let line = message.to_string() + "\n";
        // Nothing to be done if the agent has stopped reading.
        output.write_all(line.as_bytes()).ok();
        output.flush().ok();
    }
}

/// Orbit's answer as MCP content. An answer may carry `text`, an `image`
/// (`{"data": base64, "mime": "image/png"}`), or both. Anything else is
/// shown as JSON.
fn content(value: &Value) -> Vec<Value> {
    let mut content = Vec::new();
    if let Some(text) = value.get("text").and_then(Value::as_str) {
        content.push(json!({ "type": "text", "text": text }));
    }
    if let Some(image) = value.get("image") {
        if let Some(data) = image.get("data").and_then(Value::as_str) {
            let mime = image
                .get("mime")
                .and_then(Value::as_str)
                .unwrap_or("image/png");
            content.push(json!({ "type": "image", "data": data, "mimeType": mime }));
        }
    }
    if content.is_empty() {
        let text = match value {
            Value::Null => "Done.".to_string(),
            Value::String(text) => text.clone(),
            other => serde_json::to_string_pretty(other).unwrap_or_default(),
        };
        content.push(json!({ "type": "text", "text": text }));
    }
    content
}

/// An error, said so the agent knows what kind it is: `paused: …`.
fn describe(error: &Error) -> String {
    if error.code == code::FAILED {
        error.message.clone()
    } else {
        format!("{}: {}", error.code, error.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::{Reply, Request},
        socket::{tests::Folder, Listener},
    };
    use std::io::{BufReader, Cursor};

    /// What `serve` writes, kept for the test to read.
    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl Write for Output {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Output {
        /// Every message written, by id.
        fn by_id(&self) -> std::collections::HashMap<String, Value> {
            let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
            text.lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .map(|message| (message["id"].to_string(), message))
                .collect()
        }
    }

    fn run(socket: PathBuf, messages: &[Value]) -> std::collections::HashMap<String, Value> {
        let input: String = messages.iter().map(|m| m.to_string() + "\n").collect();
        let output = Output::default();
        serve(socket, Cursor::new(input), output.clone());
        output.by_id()
    }

    fn request(id: u64, method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    }

    /// A stand-in for Orbit that answers every tool with what it was asked,
    /// and records who said hello.
    fn fake_orbit(listener: Listener, hello: Arc<Mutex<Option<Value>>>) -> JoinHandle<()> {
        std::thread::spawn(move || {
            let Ok(stream) = listener.accept() else {
                return;
            };
            let mut writer = stream.try_clone().unwrap();
            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { break };
                let request = Request::from_line(&line).unwrap();
                let reply = match request.method.as_str() {
                    "hello" => {
                        *hello.lock().unwrap() = Some(request.params.clone());
                        Reply::ok(request.id, json!({ "protocol": 1 }))
                    }
                    "screenshot" => Reply::ok(
                        request.id,
                        json!({ "image": { "data": "iVBOR", "mime": "image/png" } }),
                    ),
                    "spaces" => Reply::error(
                        request.id,
                        Error::new(code::PAUSED, "The person is using this window."),
                    ),
                    _ => Reply::ok(
                        request.id,
                        json!({ "text": format!("{} {}", request.method, request.params) }),
                    ),
                };
                writer
                    .write_all((reply.to_line() + "\n").as_bytes())
                    .unwrap();
            }
        })
    }

    #[test]
    fn it_introduces_itself() {
        let answers = run(
            PathBuf::from("/nowhere/agent.sock"),
            &[
                request(
                    1,
                    "initialize",
                    json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": { "name": "claude-code", "version": "2.0" },
                    }),
                ),
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
                request(2, "tools/list", json!({})),
                request(3, "ping", json!({})),
            ],
        );
        let init = &answers["1"]["result"];
        assert_eq!(init["protocolVersion"], "2025-06-18");
        assert_eq!(init["serverInfo"]["name"], "orbit");
        assert!(init["instructions"].as_str().unwrap().contains("snapshot"));
        assert_eq!(
            answers["2"]["result"]["tools"].as_array().unwrap().len(),
            TOOLS.len()
        );
        assert_eq!(answers["3"]["result"], json!({}));
        // The notification got no answer.
        assert_eq!(answers.len(), 3);
    }

    #[test]
    fn an_unknown_version_gets_the_newest() {
        let answers = run(
            PathBuf::from("/nowhere/agent.sock"),
            &[request(
                1,
                "initialize",
                json!({ "protocolVersion": "1999-01-01" }),
            )],
        );
        assert_eq!(answers["1"]["result"]["protocolVersion"], VERSIONS[0]);
    }

    #[test]
    fn unknown_methods_and_tools_are_protocol_errors() {
        let answers = run(
            PathBuf::from("/nowhere/agent.sock"),
            &[
                request(1, "resources/list", json!({})),
                request(2, "tools/call", json!({ "name": "eval", "arguments": {} })),
            ],
        );
        assert_eq!(answers["1"]["error"]["code"], METHOD_NOT_FOUND);
        assert_eq!(answers["2"]["error"]["code"], INVALID_PARAMS);
    }

    #[test]
    fn without_orbit_a_tool_says_what_to_do() {
        let folder = Folder::new("mcp-none");
        let answers = run(
            folder.0.join("agent.sock"),
            &[request(1, "tools/call", json!({ "name": "tabs" }))],
        );
        let result = &answers["1"]["result"];
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Settings › Agents"));
    }

    #[test]
    fn tool_calls_reach_orbit_as_who_the_agent_is() {
        let folder = Folder::new("mcp-calls");
        let path = folder.0.join("agent.sock");
        let hello = Arc::new(Mutex::new(None));
        let orbit = fake_orbit(Listener::bind(&path).unwrap(), hello.clone());
        let answers = run(
            path,
            &[
                request(
                    1,
                    "initialize",
                    json!({
                        "protocolVersion": "2025-11-25",
                        "clientInfo": { "name": "claude-code", "title": "Claude Code", "version": "2.1" },
                    }),
                ),
                request(
                    2,
                    "tools/call",
                    json!({ "name": "open", "arguments": { "url": "https://example.com" } }),
                ),
                request(3, "tools/call", json!({ "name": "screenshot" })),
                request(
                    4,
                    "tools/call",
                    json!({ "name": "spaces", "arguments": {} }),
                ),
            ],
        );
        orbit.join().unwrap();

        let hello = hello.lock().unwrap().clone().unwrap();
        assert_eq!(hello["client"]["name"], "Claude Code");
        assert_eq!(hello["client"]["version"], "2.1");

        let opened = &answers["2"]["result"];
        assert_eq!(opened["isError"], false);
        assert_eq!(
            opened["content"][0]["text"],
            r#"open {"url":"https://example.com"}"#
        );

        let picture = &answers["3"]["result"]["content"][0];
        assert_eq!(picture["type"], "image");
        assert_eq!(picture["mimeType"], "image/png");

        let paused = &answers["4"]["result"];
        assert_eq!(paused["isError"], true);
        assert_eq!(
            paused["content"][0]["text"],
            "paused: The person is using this window."
        );
    }

    #[test]
    fn nothing_reaches_orbit_again_once_the_agent_has_left() {
        let folder = Folder::new("mcp-left");
        let path = folder.0.join("agent.sock");
        let hello = Arc::new(Mutex::new(None));
        let orbit = fake_orbit(Listener::bind(&path).unwrap(), hello.clone());
        let server = Server {
            socket: path.clone(),
            output: Mutex::new(Output::default()),
            agent: Mutex::new(Agent {
                name: "An agent".into(),
                version: String::new(),
            }),
            orbit: Mutex::default(),
        };
        assert!(server.orbit().is_ok());
        server.hang_up();
        orbit.join().unwrap();

        // Orbit is listening again, but a call that got here late leaves it be.
        let again = Listener::bind(&path).unwrap();
        assert_eq!(server.orbit().err().unwrap().code, code::FAILED);
        assert!(server.orbit.lock().unwrap().client.is_none());
        drop(again);
    }

    #[test]
    fn content_falls_back_to_json() {
        assert_eq!(content(&Value::Null)[0]["text"], "Done.");
        assert!(content(&json!({ "tab": "w1-t2" }))[0]["text"]
            .as_str()
            .unwrap()
            .contains("w1-t2"));
    }
}
