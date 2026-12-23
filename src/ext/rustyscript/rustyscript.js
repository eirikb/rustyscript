// Loaders used by other extensions
const ObjectProperties = {
    'nonEnumerable': {writable: true, enumerable: false, configurable: true},
    'readOnly': {writable: false, enumerable: false, configurable: true},
    'writeable': {writable: true, enumerable: true, configurable: true},
    'getterOnly': {enumerable: true, configurable: true},

    'apply': (value, type) => {
        return {
            'value': value,
            ...ObjectProperties[type]
        };
    }
}
const nonEnumerable = (value) => ObjectProperties.apply(value, nonEnumerable);
const readOnly = (value) => ObjectProperties.apply(value, readOnly);
const writeable = (value) => ObjectProperties.apply(value, writeable);
const getterOnly = (getter) => {
    return {
        get: getter,
        set() {},
        ...ObjectProperties.getterOnly
    };
}
const applyToGlobal = (properties) => Object.defineProperties(globalThis, properties);
const applyToDeno = (properties) => Object.defineProperties(globalThis.Deno, properties);

// Taken now: the host may hide Deno.core from scripts later
const ops = Deno.core.ops;

// Populate the global object
globalThis.rustyscript = {
    'register_entrypoint': (f) => ops.op_register_entrypoint(f),
    'bail': (msg) => { throw new Error(msg) },
    
    'functions': new Proxy({}, {
        get: function(_target, name) {
            return (...args) => ops.call_registered_function(name, args);
        }
    }),

    'async_functions': new Proxy({}, {
        get: function(_target, name) {
            return (...args) => ops.call_registered_function_async(name, args);
        }
    })
};
Object.freeze(globalThis.rustyscript);

export {
    nonEnumerable, readOnly, writeable, getterOnly, applyToGlobal, applyToDeno
};