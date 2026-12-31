//go:build js && wasm

package main

import (
	"context"
	"encoding/json"
	"syscall/js"

	"github.com/abcubed3/ard/samples/internal/demo"
)

func main() {
	bus := demo.NewEventBus(256)
	studio, err := NewARDSearchStudio(bus)
	if err != nil {
		js.Global().Get("console").Call("error", "ard-search wasm init failed:", err.Error())
		return
	}
	studio.SetLLMMode("wasm")

	var eventCallback js.Value
	bus.AddListener(func(ev demo.ProtocolEvent) {
		if !eventCallback.Truthy() {
			return
		}
		if raw, mErr := json.Marshal(ev); mErr == nil {
			eventCallback.Invoke(string(raw))
		}
	})

	bridge := js.Global().Get("Object").New()
	bridge.Set("getState", promiseFunc(func(_ []js.Value) (any, error) {
		return studio.Snapshot(), nil
	}))
	bridge.Set("chat", promiseFunc(func(args []js.Value) (any, error) {
		msg := ""
		if len(args) > 0 {
			msg = args[0].String()
		}
		return RunLocalChat(context.Background(), studio, msg)
	}))
	bridge.Set("updatePolicy", promiseFunc(func(args []js.Value) (any, error) {
		var patch PolicyPatch
		if len(args) > 0 {
			if err := json.Unmarshal([]byte(args[0].String()), &patch); err != nil {
				return nil, err
			}
		}
		studio.UpdatePolicy(patch)
		return studio.Snapshot(), nil
	}))
	bridge.Set("crawl", promiseFunc(func(_ []js.Value) (any, error) {
		if _, err := studio.CrawlAll(context.Background()); err != nil {
			return nil, err
		}
		return studio.Snapshot(), nil
	}))
	bridge.Set("preflight", promiseFunc(func(_ []js.Value) (any, error) {
		if _, err := studio.PreflightAll(context.Background()); err != nil {
			return nil, err
		}
		return studio.Snapshot(), nil
	}))
	bridge.Set("validateManifest", promiseFunc(func(args []js.Value) (any, error) {
		raw := ""
		if len(args) > 0 {
			raw = args[0].String()
		}
		return studio.ValidateManifestJSON([]byte(raw)), nil
	}))
	bridge.Set("reset", promiseFunc(func(_ []js.Value) (any, error) {
		studio.Reset()
		return studio.Snapshot(), nil
	}))
	bridge.Set("onEvent", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) > 0 && args[0].Type() == js.TypeFunction {
			eventCallback = args[0]
			for _, ev := range bus.History() {
				if raw, mErr := json.Marshal(ev); mErr == nil {
					eventCallback.Invoke(string(raw))
				}
			}
		}
		return nil
	}))

	js.Global().Set("ardWasmBridge", bridge)
	ev := js.Global().Get("CustomEvent").New("ard-wasm-ready")
	js.Global().Call("dispatchEvent", ev)

	select {}
}

func promiseFunc(fn func(args []js.Value) (any, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		copied := make([]js.Value, len(args))
		copy(copied, args)
		handler := js.FuncOf(func(_ js.Value, pArgs []js.Value) any {
			resolve, reject := pArgs[0], pArgs[1]
			go func() {
				val, err := fn(copied)
				if err != nil {
					reject.Invoke(js.Global().Get("Error").New(err.Error()))
					return
				}
				raw, mErr := json.Marshal(val)
				if mErr != nil {
					reject.Invoke(js.Global().Get("Error").New(mErr.Error()))
					return
				}
				resolve.Invoke(string(raw))
			}()
			return nil
		})
		return js.Global().Get("Promise").New(handler)
	})
}
