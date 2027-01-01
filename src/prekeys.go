package main

// Sigilo futuro com chaves de uso único (prekeys): o destinatário publica
// um pacote de chaves públicas descartáveis; cada mensagem usa uma, e a
// privada correspondente é apagada após abrir. Se a identidade principal
// vazar depois, as conversas passadas continuam fechadas.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
)

var prekeyMagic = []byte("PKB1")

func packBundle(items [][]byte) []byte {
	out := append([]byte{}, prekeyMagic...)
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], uint32(len(items)))
	out = append(out, tmp[:]...)
	for _, it := range items {
		binary.BigEndian.PutUint32(tmp[:], uint32(len(it)))
		out = append(out, tmp[:]...)
		out = append(out, it...)
	}
	return out
}

func unpackBundle(data []byte) ([][]byte, error) {
	if len(data) < 8 || string(data[:4]) != string(prekeyMagic) {
		return nil, errors.New("pacote de chaves de uso único não reconhecido")
	}
	n := int(binary.BigEndian.Uint32(data[4:8]))
	if n < 0 || n > 100 {
		return nil, errors.New("pacote de chaves inválido")
	}
	off := 8
	var items [][]byte
	for i := 0; i < n; i++ {
		if off+4 > len(data) {
			return nil, errors.New("pacote de chaves truncado")
		}
		l := int(binary.BigEndian.Uint32(data[off : off+4]))
		off += 4
		if l < 0 || off+l > len(data) {
			return nil, errors.New("pacote de chaves truncado")
		}
		items = append(items, data[off:off+l])
		off += l
	}
	return items, nil
}

// generatePrekeys cria n identidades descartáveis: pacote público para
// compartilhar e pacote privado cifrado com a senha para guardar.
func generatePrekeys(pass string, n int) (bundlePub, bundlePriv []byte, err error) {
	if n < 1 || n > 50 {
		n = 20
	}
	var pubs, privs [][]byte
	for i := 0; i < n; i++ {
		pub, priv, err := generate(pass)
		if err != nil {
			return nil, nil, err
		}
		pubs = append(pubs, pub)
		privs = append(privs, priv)
	}
	bundlePriv, err = sealPass(modePriv, pass, packBundle(privs))
	if err != nil {
		return nil, nil, err
	}
	return packBundle(pubs), bundlePriv, nil
}

// sendPrekey cifra+assina para uma chave descartável escolhida ao acaso.
func sendPrekey(bundlePub, plain, signerPriv []byte, signerPass string) ([]byte, error) {
	pubs, err := unpackBundle(bundlePub)
	if err != nil {
		return nil, err
	}
	if len(pubs) == 0 {
		return nil, errors.New("pacote de chaves de uso único esgotado: peça um novo ao contato")
	}
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return sealKeySigned(pubs[int(b[0])%len(pubs)], plain, signerPriv, signerPass)
}

// openPrekey tenta cada chave descartável; a que abrir é removida do
// pacote privado devolvido (uso único de verdade).
func openPrekey(bundlePriv []byte, pass string, envelope, expectedSigner []byte) (plain []byte, signerFP string, signedAt int64, newBundlePriv []byte, err error) {
	raw, err := openPass(modePriv, pass, bundlePriv)
	if err != nil {
		return nil, "", 0, nil, err
	}
	privs, err := unpackBundle(raw)
	if err != nil {
		return nil, "", 0, nil, err
	}
	for i, priv := range privs {
		plain, signed, fp, ts, oerr := openKeyFull(priv, pass, envelope, expectedSigner)
		if oerr == nil && signed {
			rest := append(append([][]byte{}, privs[:i]...), privs[i+1:]...)
			newBundlePriv, err = sealPass(modePriv, pass, packBundle(rest))
			return plain, fp, ts, newBundlePriv, err
		}
	}
	return nil, "", 0, nil, errOpen
}

// pachSendPrekeyBundle: mensagem .pach com sigilo futuro.
func pachSendPrekeyBundle(bundlePub, plain, signerPriv []byte, signerPass string) ([]byte, error) {
	env, err := sendPrekey(bundlePub, plain, signerPriv, signerPass)
	if err != nil {
		return nil, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	total := (len(env) + maxFragment - 1) / maxFragment
	now := timeNowHour()
	var packets [][]byte
	for i := 0; i < total; i++ {
		lo, hi := i*maxFragment, (i+1)*maxFragment
		if hi > len(env) {
			hi = len(env)
		}
		p := &Packet{Type: pachTypeMsg, TTL: 8, MsgID: id,
			FragIndex: uint16(i), FragTotal: uint16(total),
			CreatedAt: now, Envelope: env[lo:hi]}
		packets = append(packets, p.Marshal())
	}
	return pachBundle(packets), nil
}

// pachReceivePrekeyBundle: abre com o pacote privado e devolve o pacote
// já sem a chave usada (para salvar por cima do arquivo).
func pachReceivePrekeyBundle(bundlePriv []byte, pass string, data, expectedSigner []byte) (plain []byte, signerFP string, signedAt int64, newBundlePriv []byte, err error) {
	packets, err := pachUnbundle(data)
	if err != nil {
		return nil, "", 0, nil, err
	}
	node := NewNode()
	var envelope []byte
	for _, raw := range packets {
		env, _, _, rerr := node.ReceivePacket(raw)
		if rerr != nil {
			return nil, "", 0, nil, rerr
		}
		if env != nil {
			envelope = env
		}
	}
	if envelope == nil {
		return nil, "", 0, nil, errors.New("mensagem incompleta: faltam pacotes")
	}
	return openPrekey(bundlePriv, pass, envelope, expectedSigner)
}
