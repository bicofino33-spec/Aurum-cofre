package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

const pw = "uma frase bem longa"

func TestPassword(t *testing.T) {
	msg := []byte("segredo")
	c, err := sealPass(modePass, pw, msg)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := openPass(modePass, pw, c); err != nil || !bytes.Equal(p, msg) {
		t.Fatal("ida e volta", err)
	}
	if _, err := openPass(modePass, pw+"x", c); err == nil {
		t.Fatal("aceitou senha errada")
	}
	for i := range c {
		d := bytes.Clone(c)
		d[i] ^= 1
		if i%7 == 0 || i < 4 {
			if _, err := openPass(modePass, pw, d); err == nil {
				t.Fatal("aceitou alteração no byte", i)
			}
		}
	}
	if _, err := sealPass(modePass, "curta", msg); err == nil {
		t.Fatal("aceitou senha curta")
	}
}

func TestKeys(t *testing.T) {
	pub, priv, err := generate(pw)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("pós-quântico")
	c, err := sealKey(pub, msg)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := openKey(priv, pw, c); err != nil || !bytes.Equal(p, msg) {
		t.Fatal("ida e volta", err)
	}
	_, other, _ := generate(pw)
	if _, err := openKey(other, pw, c); err == nil {
		t.Fatal("aceitou outra chave")
	}
	c[len(c)-1] ^= 1
	if _, err := openKey(priv, pw, c); err == nil {
		t.Fatal("aceitou alteração")
	}
	for _, bad := range [][]byte{nil, []byte("CF1"), []byte("CF1\x02"), []byte("CF1\x01abc")} {
		if _, err := openKey(priv, pw, bad); err == nil {
			t.Fatal("aceitou lixo")
		}
	}
}

func TestAssinatura(t *testing.T) {
	pubA, privA, err := generate(pw) // remetente
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := generate(pw) // destinatário
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("assinado e cifrado")
	c, err := sealKeySigned(pubB, msg, privA, pw)
	if err != nil {
		t.Fatal(err)
	}
	// abre conferindo o assinante esperado
	p, signed, fp, err := openKeyEx(privB, pw, c, pubA)
	if err != nil || !signed || !bytes.Equal(p, msg) {
		t.Fatal("ida e volta assinada", err)
	}
	if fp == "" || fp != fingerprint(pubA) {
		t.Fatal("impressão digital não confere", fp)
	}
	// sem informar o esperado: abre, mas devolve quem assinou
	if _, signed, fp2, err := openKeyEx(privB, pw, c, nil); err != nil || !signed || fp2 != fp {
		t.Fatal("sem esperado", err)
	}
	// assinante esperado errado (o próprio destinatário) é recusado
	if _, _, _, err := openKeyEx(privB, pw, c, pubB); err == nil {
		t.Fatal("aceitou assinante errado")
	}
	// adulteração em qualquer região: identidade, assinatura e cifrado
	for _, i := range []int{4, 100, 2000, 3176, 4000, len(c) - 1} {
		d := bytes.Clone(c)
		d[i] ^= 1
		if _, _, _, err := openKeyEx(privB, pw, d, pubA); err == nil {
			t.Fatal("aceitou alteração no byte", i)
		}
	}
	// truncado e lixo
	for _, bad := range [][]byte{c[:100], c[:len(c)-10], []byte("CF1\x04abc")} {
		if _, _, _, err := openKeyEx(privB, pw, bad, nil); err == nil {
			t.Fatal("aceitou envelope truncado")
		}
	}
	// envelope sem assinatura não passa quando se exige assinante
	semAss, err := sealKey(pubB, msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := openKeyEx(privB, pw, semAss, pubA); err == nil {
		t.Fatal("aceitou sem assinatura exigindo assinante")
	}
	if p, signed, _, err := openKeyEx(privB, pw, semAss, nil); err != nil || signed || !bytes.Equal(p, msg) {
		t.Fatal("sem assinatura deveria abrir avisando", err)
	}
	// senha errada do assinante ao cifrar
	if _, err := sealKeySigned(pubB, msg, privA, pw+"x"); err == nil {
		t.Fatal("assinou com senha errada")
	}
}

// Arquivos gerados pela versão v1 (sem assinatura) precisam continuar abrindo.
func TestCompatibilidadeV1(t *testing.T) {
	priv, err := os.ReadFile(filepath.Join("..", "testdata", "v1-priv.cofrekey"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := os.ReadFile(filepath.Join("..", "testdata", "v1-msg.cofre"))
	if err != nil {
		t.Fatal(err)
	}
	p, signed, _, err := openKeyEx(priv, pw, c, nil)
	if err != nil || signed || string(p) != "mensagem antiga v1" {
		t.Fatal("não abriu mensagem v1", err)
	}
	s, err := os.ReadFile(filepath.Join("..", "testdata", "v1-senha.cofre"))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := openPass(modePass, pw, s); err != nil || string(p) != "senha antiga v1" {
		t.Fatal("não abriu arquivo de senha v1", err)
	}
	// chave antiga não assina: erro claro pedindo par novo
	pubB, _, err := generate(pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealKeySigned(pubB, []byte("x"), priv, pw); err == nil {
		t.Fatal("chave antiga assinou")
	}
	// e a chave pública antiga continua recebendo
	pubB64, err := os.ReadFile(filepath.Join("..", "testdata", "v1-pub.b64"))
	if err != nil {
		t.Fatal(err)
	}
	pubAntiga, err := base64.StdEncoding.DecodeString(string(pubB64))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := sealKey(pubAntiga, []byte("para a chave antiga"))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := openKey(priv, pw, c2); err != nil || string(p) != "para a chave antiga" {
		t.Fatal("chave antiga não abriu", err)
	}
}

func FuzzParsers(f *testing.F) {
	_, priv, err := generate(pw)
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("CF1\x04abc"))
	f.Add([]byte("CF1\x02"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		// nenhum parser pode entrar em pânico com entrada arbitrária
		_, _, _, _ = openKeyEx(priv, pw, data, nil)
		_, _ = openPass(modePass, pw, data)
		_, _, _ = parsePub(data)
		_ = fingerprint(data)
	})
}
