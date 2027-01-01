//go:build js && wasm

package main

import "syscall/js"

func in(v js.Value) []byte {
	n := v.Get("length").Int()
	if n < 0 || n > maxData+8192 {
		panic(errBig.Error())
	}
	b := make([]byte, n)
	js.CopyBytesToGo(b, v)
	return b
}

func out(b []byte) js.Value {
	a := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(a, b)
	return a
}

func export(name string, fn func(a []js.Value) (map[string]any, error)) {
	js.Global().Set(name, js.FuncOf(func(_ js.Value, a []js.Value) (res any) {
		defer func() {
			if r := recover(); r != nil {
				res = map[string]any{"error": "entrada inválida"}
			}
		}()
		m, err := fn(a)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return m
	}))
}

func one(b []byte, err error) (map[string]any, error) {
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": out(b)}, nil
}

func main() {
	export("cfGenerate", func(a []js.Value) (map[string]any, error) {
		pub, priv, err := generate(a[0].String())
		if err != nil {
			return nil, err
		}
		return map[string]any{"pub": out(pub), "priv": out(priv)}, nil
	})
	export("cfSealPass", func(a []js.Value) (map[string]any, error) {
		return one(sealPass(modePass, a[0].String(), in(a[1])))
	})
	export("cfOpenPass", func(a []js.Value) (map[string]any, error) {
		return one(openPass(modePass, a[0].String(), in(a[1])))
	})
	export("cfSealKey", func(a []js.Value) (map[string]any, error) { return one(sealKey(in(a[0]), in(a[1]))) })
	export("cfSealKeySigned", func(a []js.Value) (map[string]any, error) {
		return one(sealKeySigned(in(a[0]), in(a[1]), in(a[2]), a[3].String()))
	})
	export("cfOpenKey", func(a []js.Value) (map[string]any, error) {
		var expected []byte
		if len(a) > 3 && a[3].Truthy() {
			expected = in(a[3])
		}
		plain, signed, fp, ts, err := openKeyFull(in(a[0]), a[1].String(), in(a[2]), expected)
		if err != nil {
			return nil, err
		}
		return map[string]any{"data": out(plain), "signed": signed, "signer": fp, "signedAt": float64(ts)}, nil
	})
	export("cfVerifyKey", func(a []js.Value) (map[string]any, error) {
		fp, err := verifyKey(in(a[0]), a[1].String())
		if err != nil {
			return nil, err
		}
		return map[string]any{"fp": fp}, nil
	})
	export("cfFingerprint", func(a []js.Value) (map[string]any, error) {
		return map[string]any{"fp": fingerprint(in(a[0]))}, nil
	})
	export("cfPachSend", func(a []js.Value) (map[string]any, error) {
		return one(pachSendBundle(in(a[0]), in(a[1]), in(a[2]), a[3].String()))
	})
	export("cfPachReceive", func(a []js.Value) (map[string]any, error) {
		var expected []byte
		if len(a) > 3 && a[3].Truthy() {
			expected = in(a[3])
		}
		plain, fp, ts, dups, err := pachReceiveBundle(in(a[0]), a[1].String(), in(a[2]), expected)
		if err != nil {
			return nil, err
		}
		return map[string]any{"data": out(plain), "signer": fp, "signedAt": float64(ts), "dups": dups}, nil
	})
	export("cfPrekeysGen", func(a []js.Value) (map[string]any, error) {
		pub, priv, err := generatePrekeys(a[0].String(), 20)
		if err != nil { return nil, err }
		return map[string]any{"pub": out(pub), "priv": out(priv)}, nil
	})
	export("cfPachSendPrekey", func(a []js.Value) (map[string]any, error) {
		return one(pachSendPrekeyBundle(in(a[0]), in(a[1]), in(a[2]), a[3].String()))
	})
	export("cfPachReceivePrekey", func(a []js.Value) (map[string]any, error) {
		plain, fp, ts, newBundle, err := pachReceivePrekeyBundle(in(a[0]), a[1].String(), in(a[2]), nil)
		if err != nil { return nil, err }
		return map[string]any{"data": out(plain), "signer": fp, "signedAt": float64(ts), "bundle": out(newBundle)}, nil
	})
	select {}
}
