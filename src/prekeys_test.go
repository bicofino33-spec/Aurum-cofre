package main

import "testing"

func TestArgonAndPrekeys(t *testing.T) {
	pass := "senha-forte-de-teste-123"
	pub, priv, err := generate(pass)
	if err != nil { t.Fatal(err) }
	sealed, err := sealPass(modePass, pass, []byte("segredo"))
	if err != nil { t.Fatal(err) }
	if string(sealed[:3]) != "CF2" { t.Fatal("novo formato deveria ser CF2/Argon2id") }
	plain, err := openPass(modePass, pass, sealed)
	if err != nil || string(plain) != "segredo" { t.Fatalf("argon roundtrip: %v %q", err, plain) }
	bundlePub, bundlePriv, err := generatePrekeys(pass, 3)
	if err != nil { t.Fatal(err) }
	env, err := sendPrekey(bundlePub, []byte("oi futuro"), priv, pass)
	if err != nil { t.Fatal(err) }
	plain, fp, _, newBundle, err := openPrekey(bundlePriv, pass, env, pub)
	if err != nil || string(plain) != "oi futuro" || fp == "" { t.Fatalf("prekey open: %v %q", err, plain) }
	if _, _, _, _, err := openPrekey(newBundle, pass, env, pub); err == nil {
		t.Fatal("chave de uso único deveria ter sido apagada")
	}
}
