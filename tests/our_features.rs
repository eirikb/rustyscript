//! What this fork adds to upstream. One of these failing after a merge means a feature got lost.
#![cfg(feature = "web")]

use rustyscript::extensions::deno_permissions::{Host, NetDescriptor, Permissions};
use rustyscript::serde_json::{json, Value};
use rustyscript::{json_args, ExtensionOptions, Module, Runtime, RuntimeOptions, WebOptions};

fn web(web: WebOptions) -> RuntimeOptions {
    RuntimeOptions {
        extension_options: ExtensionOptions {
            web,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn run(options: RuntimeOptions, file: &str, code: &str) -> Result<Value, rustyscript::Error> {
    let mut runtime = Runtime::new(options)?;
    let module = runtime.load_module(&Module::new(file, code))?;
    runtime.call_function(Some(&module), "default", json_args!())
}

/// Everything over the network but these addresses, and nothing else
fn all_but(deny_net: &[&str]) -> WebOptions {
    let denied = deny_net
        .iter()
        .map(|net| NetDescriptor(Host::IpSubnet(net.parse().unwrap()), None))
        .collect();
    // An empty deny list would deny everything
    let denied = Some(denied).filter(|denied: &Vec<_>| !denied.is_empty());
    WebOptions {
        deno_permissions: Some(Permissions {
            net: Permissions::new_unary(Some(vec![]), denied, false),
            ..Permissions::none_without_prompt()
        }),
        raw_net: false,
        ..Default::default()
    }
}

const NAME_OF: &str = "const nameOf = async (f) => { try { await f(); return 'went through' } catch (e) { return `${e.name}: ${e.message}` } };";

#[test]
fn a_module_that_throws_after_an_await_fails() {
    for thrown in ["'a string'", "new Error('an error')", "{ an: 'object' }", "undefined", "null"] {
        for wait in ["await 0;", "await new Promise(r => setTimeout(r, 5));", ""] {
            let code = format!("{wait} throw {thrown}; export default () => 1;");
            assert!(run(RuntimeOptions::default(), "a.js", &code).is_err(), "{code}");
        }
    }
}

#[test]
fn a_function_that_throws_after_an_await_fails() {
    let code = "export default async () => { await new Promise(r => setTimeout(r, 5)); throw 'late' }";
    let error = run(RuntimeOptions::default(), "a.js", code).unwrap_err();
    assert!(error.to_string().contains("late"), "{error}");
}

#[test]
fn a_rejection_nobody_handles_does_not_stop_the_script() {
    let code = "
        Promise.reject(new Error('lost'));
        await new Promise(r => setTimeout(r, 5));
        export default async () => {
            Promise.reject('lost');
            await new Promise(r => setTimeout(r, 5));
            return 'done';
        }";
    assert_eq!(run(RuntimeOptions::default(), "a.js", code).unwrap(), json!("done"));
}

#[test]
fn a_fetch_hook_sees_every_fetch_and_can_answer_it() {
    let code = "
        globalThis.__fetchHook = (original, input, init) => new Response(`${typeof original} ${input} ${init.method}`);
        export default async () => (await fetch('https://example.com/x', { method: 'PUT' })).text();";
    assert_eq!(
        run(RuntimeOptions::default(), "a.js", code).unwrap(),
        json!("function https://example.com/x PUT")
    );
}

#[test]
fn an_error_names_the_line_of_the_typescript_source() {
    let source = |body: &str| {
        format!("type A = {{\n  a: string;\n}};\ninterface B {{\n  b: number;\n}}\nexport default {body} => {{\n  throw new Error('here');\n}};\n")
    };
    // Thrown at once, and thrown in a promise: two ways through the runtime
    for (body, place) in [("()", "a.ts:"), ("async ()", "a.ts:8:")] {
        let error = run(RuntimeOptions::default(), "a.ts", &source(body)).unwrap_err().to_string();
        assert!(error.contains("Error: here") && error.contains(place), "{body}: {error}");
    }
}

#[test]
fn arguments_arrive_as_they_were_sent() {
    let mut runtime = Runtime::new(RuntimeOptions::default()).unwrap();
    let module = runtime
        .load_module(&Module::new("a.js", "export default (...args) => args"))
        .unwrap();
    let sent = json!(["it's \\ \u{2028} `${x}`", 1.5, null, { "__proto__": 1, "a": [true] }, 7]);
    let got: Value = runtime.call_function(Some(&module), "default", &sent).unwrap();
    assert_eq!(got, sent);
}

#[test]
fn a_denied_range_covers_literals_and_the_addresses_names_resolve_to() {
    let code = format!("{NAME_OF} export default async () => Promise.all([
        'http://127.0.0.1:59999/', 'http://127.9.9.9:59999/', 'http://2130706433:59999/', 'http://[::ffff:127.0.0.1]:59999/', 'http://[::1]:59999/', 'http://localhost:59999/',
    ].map((url) => nameOf(() => fetch(url))))");
    let refused = run(web(all_but(&["127.0.0.0/8", "::1/128"])), "a.js", &code).unwrap();
    for answer in refused.as_array().unwrap() {
        assert!(answer.as_str().unwrap().contains("net access"), "{refused}");
    }
    let next_to = format!("{NAME_OF} export default () => nameOf(() => fetch('http://[::2]:59999/'))");
    let answer = run(web(all_but(&["127.0.0.0/8", "::1/128"])), "a.js", &next_to).unwrap();
    assert!(answer.as_str().unwrap().starts_with("TypeError: error sending request") && !answer.as_str().unwrap().contains("net access"), "{answer}");
    // Not because nothing listens there: without the rule the same calls get as far as connecting
    let tried = run(web(all_but(&[])), "a.js", &code).unwrap();
    for answer in tried.as_array().unwrap() {
        assert!(!answer.as_str().unwrap().contains("net access"), "{tried}");
    }
}

#[test]
fn without_raw_net_no_op_opens_a_connection() {
    let code = format!("{NAME_OF} const {{ ops }} = Deno.core; export default async () => {{
        const out = {{}};
        for (const name of Object.keys(ops).filter((n) => /^op_(net|dns|quic|tls)_/.test(n))) out[name] = await nameOf(() => ops[name]());
        for (const [name, f] of Object.entries({{
            connect: () => Deno.connect({{ hostname: '1.1.1.1', port: 80 }}),
            connectTls: () => Deno.connectTls({{ hostname: '1.1.1.1', port: 443 }}),
            listen: () => Deno.listen({{ port: 0 }}),
            listenDatagram: () => Deno.listenDatagram({{ port: 0, transport: 'udp' }}),
            resolveDns: () => Deno.resolveDns('example.com', 'A'),
        }})) out[name] = await nameOf(f);
        return out;
    }}");
    let out = run(web(all_but(&[])), "a.js", &code).unwrap();
    let out = out.as_object().unwrap();
    assert!(out.len() > 40, "the op names have changed: {out:?}");
    for (name, answer) in out {
        // These open nothing: two hand out a key, one reads a connection that must already be there
        let kept = ["op_tls_key_null", "op_tls_key_static", "op_tls_peer_certificate"].contains(&name.as_str());
        assert!(kept || answer.as_str().unwrap().contains("disabled"), "{name}: {answer}");
    }
    // fetch, and a client of its own, still work: they get as far as connecting
    let code = format!("{NAME_OF} export default () => nameOf(() => fetch('http://127.0.0.1:59999/', {{ client: Deno.createHttpClient({{}}) }}))");
    let answer = run(web(all_but(&[])), "a.js", &code).unwrap();
    assert!(answer.as_str().unwrap().starts_with("TypeError: error sending request"), "{answer}");
}

#[test]
fn no_lock_is_shared_with_the_other_runtimes_of_the_process() {
    let code = format!("{NAME_OF} const {{ ops }} = Deno.core; export default async () => {{
        const out = {{}};
        for (const name of Object.keys(ops).filter((n) => n.startsWith('op_lock_'))) out[name] = await nameOf(() => ops[name]());
        return out;
    }}");
    let out = run(RuntimeOptions::default(), "a.js", &code).unwrap();
    let out = out.as_object().unwrap();
    assert!(out.len() >= 7, "the op names have changed: {out:?}");
    assert!(out.values().all(|answer| answer.as_str().unwrap().contains("disabled")), "{out:?}");
}

#[test]
fn a_failed_fetch_says_why() {
    let code = "export default async () => { try { await fetch('http://127.0.0.1:59999/x') } catch (e) { return [e.name, e.message, e.stack] } }";
    let out = run(RuntimeOptions::default(), "a.js", code).unwrap();
    assert_eq!(out[0], "TypeError");
    for text in [&out[1], &out[2]] {
        let text = text.as_str().unwrap();
        assert!(text.contains("error sending request for url (http://127.0.0.1:59999/x)") && text.contains("Connection refused"), "{text}");
    }
}

#[test]
fn image_data_is_made_in_script_memory_and_otherwise_as_before() {
    let code = "export default () => {
        const said = (f) => { try { return f() } catch (e) { return e.name } };
        class Mine extends ImageData {}
        const made = new ImageData(3, 2), half = new ImageData(1, 1, { pixelFormat: 'rgba-float16' });
        return [
            made instanceof ImageData, made.width, made.height, made.data.length, made.data.constructor.name,
            half.data.constructor.name, new ImageData(new Uint8ClampedArray(16), 2).height,
            new Mine(1, 1) instanceof Mine, made.constructor === ImageData,
            said(() => new ImageData(0, 1)), said(() => new ImageData(1)), said(() => new ImageData(2 ** 31, 2 ** 31)),
        ]
    }";
    let made = run(web(WebOptions::default()), "a.js", code).unwrap();
    assert_eq!(
        made,
        json!([
            true, 3, 2, 24, "Uint8ClampedArray", "Float16Array", 2, true, true, "IndexSizeError",
            "TypeError", "RangeError"
        ])
    );
}

#[test]
fn without_raw_net_a_client_of_the_scripts_own_takes_only_an_http_proxy() {
    let code = format!(
        "{NAME_OF} export default async () => {{
            let reads = 0;
            const turning = {{ toString: () => reads++ ? 'socks5://a.test:1' : 'http://a.test:1' }};
            const out = [];
            for (const proxy of [
                {{ url: 'socks5://a.test:1' }}, {{ url: 'socks5h://a.test:1' }}, {{ url: ' SOCKS5://a.test:1' }},
                {{ transport: 'socks5', url: 'socks5://a.test:1' }}, {{ transport: 'tcp', hostname: 'a.test', port: 1 }},
                {{ transport: 'vsock', cid: 2, port: 1 }}, {{ transport: 'unix', path: '/tmp/a' }}, {{ url: 'nothing' }},
                {{ url: 'http://a.test:1' }}, {{ transport: 'https', url: 'https://a.test:1' }}, {{ url: turning }}, undefined,
            ]) out.push((await nameOf(() => Deno.createHttpClient({{ proxy }}))).split(':')[0]);
            return out;
        }}"
    );
    let out = run(web(all_but(&[])), "a.js", &code).unwrap();
    let mut expected = vec!["NotCapable"; 8];
    expected.extend(["went through"; 4]);
    assert_eq!(out, json!(expected));
}

#[test]
fn a_script_works_without_deno_core() {
    let mut runtime = Runtime::new(web(WebOptions::default())).unwrap();
    runtime.register_function("twice", |args| Ok(json!(args[0].as_i64().unwrap() * 2))).unwrap();
    runtime.eval::<Value>("delete Deno.core").unwrap();
    let out: Value = runtime.eval("console.log('still prints'); rustyscript.functions.twice(21)").unwrap();
    assert_eq!(out, json!(42));
}

/// Deno throws these from Rust by name. A name nobody registered becomes `undefined` in the script.
#[test]
fn every_error_deno_throws_is_one_a_script_can_read() {
    let sources = std::process::Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--features", "web"])
        .output()
        .unwrap();
    let metadata: Value = rustyscript::serde_json::from_slice(&sources.stdout).unwrap();
    let mut names = std::collections::BTreeSet::new();
    for package in metadata["packages"].as_array().unwrap() {
        let name = package["name"].as_str().unwrap();
        if !["deno_core", "deno_web", "deno_fetch", "deno_crypto", "deno_net", "deno_permissions", "deno_tls"].contains(&name) {
            continue;
        }
        let root = std::path::Path::new(package["manifest_path"].as_str().unwrap()).parent().unwrap();
        for file in std::fs::read_dir(root).unwrap() {
            let file = file.unwrap().path();
            if file.extension().is_some_and(|e| e == "rs") {
                let source = std::fs::read_to_string(file).unwrap();
                for before in ["#[class(\"", "JsErrorBox::new(\"", "JsErrorBox::new(\n    \"", "JsErrorBox::new(\n      \""] {
                    names.extend(source.split(before).skip(1).filter_map(|rest| rest.split('"').next()).map(String::from));
                }
            }
        }
    }
    assert!(names.contains("DOMExceptionInvalidAccessError") && names.len() > 15, "{names:?}");
    let code = "export default (names) => names.filter((name) => !(Deno.core.buildCustomError(name, 'why')?.message === 'why'))";
    let mut runtime = Runtime::new(web(WebOptions::default())).unwrap();
    let module = runtime.load_module(&Module::new("a.js", code)).unwrap();
    let missing: Value = runtime.call_function(Some(&module), "default", json_args!(names, "")).unwrap();
    assert_eq!(missing, json!([]));
}

#[test]
fn a_refused_key_says_so_the_way_browsers_do() {
    let code = format!(
        "{NAME_OF} export default async () => {{
            const key = await crypto.subtle.generateKey({{ name: 'HMAC', hash: 'SHA-256' }}, false, ['sign']);
            return [
                await nameOf(() => crypto.subtle.exportKey('raw', key)),
                await nameOf(() => crypto.subtle.digest('MD5', new Uint8Array(1))),
                await nameOf(() => crypto.getRandomValues(new Float32Array(1))),
            ].map((said) => said.split(':')[0]);
        }}"
    );
    let out = run(web(WebOptions::default()), "a.js", &code).unwrap();
    assert_eq!(out, json!(["InvalidAccessError", "NotSupportedError", "TypeMismatchError"]));
}
