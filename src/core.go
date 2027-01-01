// Núcleo criptográfico: biblioteca padrão do Go + Argon2id vendorizado (x/crypto, BSD).
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"

	"cofre/internal/argon2"
)

const (
	iterations = 600_000 // fixo: nunca lido do arquivo
	saltLen    = 16
	maxData    = 50<<20 + 1024
	modePass   = 1
	modeKey    = 2
	modePriv   = 3
)

var (
	magic    = []byte("CF1")
	errOpen  = errors.New("não foi possível abrir: senha ou chave errada, ou arquivo alterado")
	errBig   = errors.New("limite de 50 MB excedido")
	errShort = errors.New("senha muito curta: use pelo menos 12 caracteres")
	errLong  = errors.New("senha longa demais: use no máximo 256 caracteres")
)

func header(mode byte) []byte { return append(append([]byte{}, magic...), mode) }

func check(data []byte, mode byte) error {
	if len(data) > maxData+2048 {
		return errBig
	}
	if len(data) < 4 || (string(data[:3]) != "CF1" && string(data[:3]) != "CF2") || data[3] != mode {
		return errors.New("formato não reconhecido para esta operação")
	}
	return nil
}

// passAEAD: arquivos novos (CF2) usam Argon2id (64 MiB, 3 passagens);
// arquivos antigos (CF1) continuam abrindo com PBKDF2.
func passAEAD(pass string, salt []byte) (cipher.AEAD, error) {
	return passAEADKDF(pass, salt, true)
}

func passAEADKDF(pass string, salt []byte, argon bool) (cipher.AEAD, error) {
	var key []byte
	if argon {
		key = argon2.IDKey([]byte(pass), salt, 3, 64*1024, 4, 32)
	} else {
		var err error
		key, err = pbkdf2.Key(sha256.New, pass, salt, iterations, 32)
		if err != nil {
			return nil, err
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealPass(mode byte, pass string, plain []byte) ([]byte, error) {
	if n := len([]rune(pass)); n < 12 {
		return nil, errShort
	} else if n > 256 {
		return nil, errLong
	}
	if len(plain) > maxData {
		return nil, errBig
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	a, err := passAEAD(pass, salt)
	if err != nil {
		return nil, err
	}
	padded := plain
	if mode != modePriv {
		var err error
		padded, err = padPlain(plain)
		if err != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	head := append([]byte("CF2"), mode); head = append(head, salt...)
	return append(head, a.Seal(nil, nil, padded, head)...), nil
}

func openPass(mode byte, pass string, data []byte) ([]byte, error) {
	if err := check(data, mode); err != nil {
		return nil, err
	}
	if len(data) < 4+saltLen+28 { // cabeçalho + salt + nonce + tag do GCM
		return nil, errOpen
	}
	head := data[:4+saltLen]
	a, err := passAEADKDF(pass, head[4:], string(data[:3]) == "CF2")
	if err != nil {
		return nil, err
	}
	plain, err := a.Open(nil, nil, data[len(head):], head)
	if err != nil {
		return nil, errOpen
	}
	if mode == modePriv {
		return plain, nil
	}
	return unpadPlain(plain), nil
}

// generate devolve a chave pública v2 (cifrar + assinar) e a privada,
// esta já cifrada com a senha.
func generate(pass string) (pub, priv []byte, err error) {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	raw, err := k.Bytes()
	if err != nil {
		return nil, nil, err
	}
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	payload := append(append(append([]byte{}, privMagic...), raw...), sk.Bytes()...)
	priv, err = sealPass(modePriv, pass, payload)
	if err != nil {
		return nil, nil, err
	}
	pub = append(append(append([]byte{}, pubMagic...), k.PublicKey().Bytes()...), sk.PublicKey().Bytes()...)
	return pub, priv, nil
}

func sealKey(pub, plain []byte) ([]byte, error) {
	if len(plain) > maxData {
		return nil, errBig
	}
	hpkePub, _, err := parsePub(pub)
	if err != nil {
		return nil, err
	}
	pk, err := hpke.MLKEM768X25519().NewPublicKey(hpkePub)
	if err != nil {
		return nil, errors.New("chave pública inválida")
	}
	padded, err := padPlain(plain)
	if err != nil {
		return nil, err
	}
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), header(modeKey), padded)
	if err != nil {
		return nil, err
	}
	return append(header(modeKey), ct...), nil
}

func openKey(priv []byte, pass string, data []byte) ([]byte, error) {
	if err := check(data, modeKey); err != nil {
		return nil, err
	}
	raw, _, err := parsePriv(priv, pass)
	if err != nil {
		return nil, err
	}
	k, err := hpke.MLKEM768X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, errOpen
	}
	plain, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), header(modeKey), data[4:])
	if err != nil {
		return nil, errOpen
	}
	return unpadPlain(plain), nil
}

// ---- Assinatura digital ML-DSA-65 (FIPS 204), formato v2 ----
//
// Chave pública v2:  "CFP2" || chave HPKE (1216) || chave ML-DSA-65 (1952)
// Chave privada v2:  arquivo cifrado com senha contendo
//                    "CFK2" || semente HPKE (32) || semente ML-DSA (32)
// Envelope assinado: "CF1" 0x04 || identidade pública do assinante (3172) ||
//                    assinatura ML-DSA-65 (3309) || texto cifrado HPKE
// A assinatura cobre o domínio, o hash da chave do destinatário e o hash do
// texto cifrado, e é verificada antes de qualquer tentativa de decifrar.
// Chaves e envelopes antigos (sem assinatura) continuam sendo aceitos.

const (
	modeSigned   = 4
	modeSignedTS = 5
	hpkePubLen   = 1216
	mldsaPubLen  = 1952
	mldsaSigLen  = 3309
	sigContext   = "cofre-hibrido/assinatura/v2"
)

var (
	pubMagic  = []byte("CFP2")
	privMagic = []byte("CFK2")
	errSig    = errors.New("assinatura inválida: o conteúdo foi alterado ou não veio do assinante esperado")
)

// parsePub separa a chave pública v2; aceita também a chave antiga só-HPKE.
func parsePub(pub []byte) (hpkePub, sigPub []byte, err error) {
	if len(pub) == hpkePubLen {
		return pub, nil, nil
	}
	if len(pub) == 4+hpkePubLen+mldsaPubLen && bytes.Equal(pub[:4], pubMagic) {
		return pub[4 : 4+hpkePubLen], pub[4+hpkePubLen:], nil
	}
	return nil, nil, errors.New("chave pública inválida")
}

// fingerprint devolve a impressão digital da chave de assinatura (SHA-256),
// para conferência por um canal confiável. Vazia para chaves antigas.
func fingerprint(pub []byte) string {
	hpkePub, sigPub, err := parsePub(pub)
	if err != nil || sigPub == nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("cofre-hibrido/identidade/v2"))
	h.Write([]byte{0})
	h.Write(hpkePub)
	h.Write(sigPub)
	return hex.EncodeToString(h.Sum(nil))
}

// parsePriv abre o arquivo de chave privada e separa as sementes.
func parsePriv(priv []byte, pass string) (hpkeSeed, sigSeed []byte, err error) {
	raw, err := openPass(modePriv, pass, priv)
	if err != nil {
		return nil, nil, errors.New("senha da chave privada errada, ou arquivo de chave inválido")
	}
	if len(raw) == 32 { // chave antiga, sem assinatura
		return raw, nil, nil
	}
	if len(raw) == 4+32+32 && bytes.Equal(raw[:4], privMagic) {
		return raw[4:36], raw[36:68], nil
	}
	return nil, nil, errors.New("arquivo de chave inválido")
}

func signedMessage(recipientPub, ct []byte, mode byte, ts int64) []byte {
	rh := sha512.Sum512(recipientPub)
	ch := sha512.Sum512(ct)
	msg := append([]byte(sigContext), 0, mode)
	msg = binary.BigEndian.AppendUint64(msg, uint64(ts))
	msg = append(msg, rh[:]...)
	msg = binary.BigEndian.AppendUint64(msg, uint64(len(ct)))
	return append(msg, ch[:]...)
}

// sealKeySigned cifra para o destinatário e assina com a chave do remetente.
func sealKeySigned(pub, plain, signerPriv []byte, signerPass string) ([]byte, error) {
	hpkePub, _, err := parsePub(pub)
	if err != nil {
		return nil, err
	}
	signerHpkeSeed, sigSeed, err := parsePriv(signerPriv, signerPass)
	if err != nil {
		return nil, err
	}
	if sigSeed == nil {
		return nil, errors.New("sua chave é antiga e não tem assinatura: gere um par novo para assinar")
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sigSeed)
	if err != nil {
		return nil, err
	}
	ct, err := sealKey(hpkePub, plain) // inclui o cabeçalho CF1 0x02
	if err != nil {
		return nil, err
	}
	ts := time.Now().Unix()
	sig, err := sk.Sign(nil, signedMessage(hpkePub, ct, modeSignedTS, ts), &mldsa.Options{Context: sigContext})
	if err != nil {
		return nil, err
	}
	signerK, err := hpke.MLKEM768X25519().NewPrivateKey(signerHpkeSeed)
	if err != nil {
		return nil, err
	}
	signerPub := append(append(append([]byte{}, pubMagic...), signerK.PublicKey().Bytes()...), sk.PublicKey().Bytes()...)
	out := header(modeSignedTS)
	out = append(out, signerPub...)
	out = binary.BigEndian.AppendUint64(out, uint64(ts))
	out = append(out, sig...)
	return append(out, ct...), nil
}

// openKeyEx decifra envelopes assinados e antigos. Se expectedSigner for a
// chave pública v2 de quem deveria ter assinado, a assinatura precisa ser
// dela; sem isso, devolve a impressão digital de quem assinou para conferência.
func openKeyEx(priv []byte, pass string, data, expectedSigner []byte) (plain []byte, signed bool, signerFP string, err error) {
	plain, signed, signerFP, _, err = openKeyFull(priv, pass, data, expectedSigner)
	return plain, signed, signerFP, err
}

// openKeyFull é como openKeyEx e também devolve a data da assinatura (0 se antiga).
func openKeyFull(priv []byte, pass string, data, expectedSigner []byte) (plain []byte, signed bool, signerFP string, signedAt int64, err error) {
	if len(data) >= 4 && (data[3] == modeSigned || data[3] == modeSignedTS) {
		mode := data[3]
		if err := check(data, mode); err != nil {
			return nil, false, "", 0, err
		}
		const bundleLen = 4 + hpkePubLen + mldsaPubLen
		tsLen := 0
		if mode == modeSignedTS {
			tsLen = 8
		}
		if len(data) < 4+bundleLen+tsLen+mldsaSigLen+4 {
			return nil, false, "", 0, errOpen
		}
		signerBundle := data[4 : 4+bundleLen]
		_, signerPub, perr := parsePub(signerBundle)
		if perr != nil || signerPub == nil {
			return nil, false, "", 0, errSig
		}
		rest := data[4+bundleLen:]
		if tsLen == 8 {
			signedAt = int64(binary.BigEndian.Uint64(rest[:8]))
			rest = rest[8:]
		}
		sig := rest[:mldsaSigLen]
		ct := rest[mldsaSigLen:]
		if len(expectedSigner) > 0 {
			if _, want, werr := parsePub(expectedSigner); werr != nil || want == nil {
				return nil, false, "", 0, errors.New("chave pública do assinante esperado inválida ou antiga (sem assinatura)")
			} else if !bytes.Equal(expectedSigner, signerBundle) {
				return nil, false, "", 0, errSig
			}
		}
		hpkeSeed, _, perr := parsePriv(priv, pass)
		if perr != nil {
			return nil, false, "", 0, perr
		}
		k, kerr := hpke.MLKEM768X25519().NewPrivateKey(hpkeSeed)
		if kerr != nil {
			return nil, false, "", 0, errOpen
		}
		pk, verr := mldsa.NewPublicKey(mldsa.MLDSA65(), signerPub)
		if verr != nil {
			return nil, false, "", 0, errSig
		}
		if verr := mldsa.Verify(pk, signedMessage(k.PublicKey().Bytes(), ct, mode, signedAt), sig, &mldsa.Options{Context: sigContext}); verr != nil {
			return nil, false, "", 0, errSig
		}
		plain, err = openKeyRaw(hpkeSeed, ct)
		if err != nil {
			return nil, false, "", 0, err
		}
		return plain, true, fingerprint(signerBundle), signedAt, nil
	}
	if len(expectedSigner) > 0 {
		return nil, false, "", 0, errors.New("este conteúdo não tem assinatura, mas você pediu para conferir o assinante")
	}
	plain, err = openKey(priv, pass, data)
	return plain, false, "", 0, err
}

func openKeyRaw(hpkeSeed, data []byte) ([]byte, error) {
	if err := check(data, modeKey); err != nil {
		return nil, err
	}
	k, err := hpke.MLKEM768X25519().NewPrivateKey(hpkeSeed)
	if err != nil {
		return nil, errOpen
	}
	plain, err := hpke.Open(k, hpke.HKDFSHA256(), hpke.AES256GCM(), header(modeKey), data[4:])
	if err != nil {
		return nil, errOpen
	}
	return unpadPlain(plain), nil
}

// ---- Envelope interno com preenchimento (privacidade de tamanho) ----
// "CFI2" || comprimento (4 bytes) || dados || enchimento aleatório até a
// próxima faixa de tamanho. Quem vê o arquivo cifrado só sabe a faixa.
var padBuckets = []int{4096, 65536, 1 << 20, 4 << 20, 16 << 20, 52 << 20}

func padPlain(plain []byte) ([]byte, error) {
	total := 8 + len(plain)
	size := total
	for _, b := range padBuckets {
		if total <= b {
			size = b
			break
		}
	}
	out := make([]byte, size)
	copy(out, []byte("CFI2"))
	binary.BigEndian.PutUint32(out[4:8], uint32(len(plain)))
	copy(out[8:], plain)
	if size > total {
		if _, err := rand.Read(out[total:]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func unpadPlain(data []byte) []byte {
	if len(data) >= 8 && string(data[:4]) == "CFI2" {
		n := int(binary.BigEndian.Uint32(data[4:8]))
		if n >= 0 && 8+n <= len(data) {
			return data[8 : 8+n]
		}
	}
	return data // formato antigo, sem enchimento
}

// verifyKey confere se o arquivo de chave privada abre com a senha e devolve
// a impressão digital da identidade (para testar a cópia de segurança).
func verifyKey(priv []byte, pass string) (string, error) {
	hpkeSeed, sigSeed, err := parsePriv(priv, pass)
	if err != nil {
		return "", err
	}
	if sigSeed == nil {
		return "", errors.New("chave antiga, sem assinatura: ela abre, mas gere um par novo para assinar")
	}
	k, err := hpke.MLKEM768X25519().NewPrivateKey(hpkeSeed)
	if err != nil {
		return "", errOpen
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sigSeed)
	if err != nil {
		return "", errOpen
	}
	pub := append(append(append([]byte{}, pubMagic...), k.PublicKey().Bytes()...), sk.PublicKey().Bytes()...)
	return fingerprint(pub), nil
}
