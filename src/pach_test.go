package main

import (
	"bytes"
	"testing"
)

func TestPachBundleRoundTrip(t *testing.T) {
	aPub, aPriv, err := generate("senha longa de teste A")
	if err != nil {
		t.Fatal(err)
	}
	bPub, bPriv, err := generate("senha longa de teste B")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("mensagem do protocolo aurum")
	bundle, err := pachSendBundle(bPub, msg, aPriv, "senha longa de teste A")
	if err != nil {
		t.Fatal(err)
	}
	plain, fp, _, dups, err := pachReceiveBundle(bPriv, "senha longa de teste B", bundle, aPub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, msg) || fp != fingerprint(aPub) || dups != 0 {
		t.Fatalf("round trip falhou: %q %s dups=%d", plain, fp, dups)
	}
	// Assinante errado é recusado.
	if _, _, _, _, err := pachReceiveBundle(bPriv, "senha longa de teste B", bundle, bPub); err == nil {
		t.Fatal("assinante errado deveria ser recusado")
	}
	// Pacote adulterado é detectado.
	bad := append([]byte{}, bundle...)
	bad[len(bad)-1] ^= 1
	if _, _, _, _, err := pachReceiveBundle(bPriv, "senha longa de teste B", bad, aPub); err == nil {
		t.Fatal("pacote adulterado deveria ser detectado")
	}
}
