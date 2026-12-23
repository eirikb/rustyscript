import { core } from "ext:core/mod.js";
const headers = core.loadExtScript("ext:deno_fetch/20_headers.js");
const formData = core.loadExtScript("ext:deno_fetch/21_formdata.js");
const httpClient = core.loadExtScript("ext:deno_fetch/22_http_client.js");
const request = core.loadExtScript("ext:deno_fetch/23_request.js");
const response = core.loadExtScript("ext:deno_fetch/23_response.js");
const fetch = core.loadExtScript("ext:deno_fetch/26_fetch.js");
const eventSource = core.loadExtScript("ext:deno_fetch/27_eventsource.js");

Deno.core.setWasmStreamingCallback(fetch.handleWasmStreaming);

import {applyToGlobal, writeable, nonEnumerable} from 'ext:rustyscript/rustyscript.js';

// Deno says only "fetch failed", and why in `cause`. Scripts log and show the message, so it keeps
// saying why.
const sayWhy = (error) => {
    const why = error?.message === 'fetch failed' && error.cause?.message;
    if (why) {
        // A script can make `stack` anything (Error.prepareStackTrace)
        if (typeof error.stack === 'string') error.stack = error.stack.replace('fetch failed', () => why);
        error.message = why;
        delete error.cause;
    }
    throw error;
};
const originalFetch = (input, init) => fetch.fetch(input, init).catch(sayWhy);
applyToGlobal({
    fetch: writeable(function fetch(input, init) {
        const hook = globalThis.__fetchHook;
        if (hook) return hook(originalFetch, input, init);
        return originalFetch(input, init);
    }),
    Request: nonEnumerable(request.Request),
    Response: nonEnumerable(response.Response),
    Headers: nonEnumerable(headers.Headers),
    FormData: nonEnumerable(formData.FormData),
    EventSource: nonEnumerable(eventSource.EventSource)
});

globalThis.Deno.HttpClient = httpClient.HttpClient;

// Read once and copied without a prototype, so what is checked is what Deno gets
const { op_check_client_proxy } = core.ops;
globalThis.Deno.createHttpClient = function createHttpClient(options) {
    const own = { __proto__: null, ...options };
    if (own.proxy) {
        const proxy = { __proto__: null, ...own.proxy };
        for (const key of ['transport', 'url']) if (key in proxy) proxy[key] = `${proxy[key]}`;
        op_check_client_proxy(proxy.transport ?? 'http', proxy.url ?? '');
        own.proxy = proxy;
    }
    return httpClient.createHttpClient(own);
};
