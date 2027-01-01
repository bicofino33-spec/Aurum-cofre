// Protocolo Aurum de Comunicação Híbrida (PACH) — protótipo v0.1
//
// Ideia de Fabio Renato Baum: um protocolo revolucionário e híbrido em
// todos os sentidos ao mesmo tempo:
//   - híbrido clássico + pós-quântico (X25519 + ML-KEM-768, assinatura ML-DSA-65)
//   - híbrido de caminhos (internet, rádio, offline aparelho-a-aparelho,
//     arquivo levado na mão — qualquer transporte carrega o mesmo pacote)
//   - híbrido de tempo (entrega imediata ou guarda-e-carrega, estilo rede
//     tolerante a atraso, até encontrar o destinatário)
//
// O pacote é autossuficiente: cifrado e assinado de ponta a ponta.
// Quem carrega (relé) não lê, não altera sem ser detectado e não precisa
// de conta nem de servidor. Pacotes duplicados vindos por caminhos
// diferentes são reconhecidos e descartados; fragmentos se remontam.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Formato do pacote PACH v1:
//   magic "PACH" | versão(1) | tipo(1) | ttl(1) | reservado(1)
//   id da mensagem(16) | fragmento atual(2) | total de fragmentos(2)
//   criado em unix(8) | tamanho do envelope(4) | envelope cifrado+assinado
//   soma de conferência do cabeçalho+envelope(32, SHA-256 truncado p/ 16)
var pachMagic = []byte("PACH")

const (
	pachVersion   = 1
	pachTypeMsg   = 1
	pachTypeAck   = 2
	pachHeaderLen = 4 + 4 + 16 + 2 + 2 + 8 + 4
	pachCheckLen  = 16
	maxFragment   = 32 * 1024 // envelope por fragmento (cabe em rádio/QR/pacote)
)

type Packet struct {
	Type      byte
	TTL       byte
	MsgID     [16]byte
	FragIndex uint16
	FragTotal uint16
	CreatedAt int64
	Envelope  []byte // envelope do Aurum Cofre (cifrado + assinado)
}

func (p *Packet) Marshal() []byte {
	buf := make([]byte, 0, pachHeaderLen+len(p.Envelope)+pachCheckLen)
	buf = append(buf, pachMagic...)
	buf = append(buf, pachVersion, p.Type, p.TTL, 0)
	buf = append(buf, p.MsgID[:]...)
	var tmp [8]byte
	binary.BigEndian.PutUint16(tmp[:2], p.FragIndex)
	binary.BigEndian.PutUint16(tmp[2:4], p.FragTotal)
	buf = append(buf, tmp[:4]...)
	binary.BigEndian.PutUint64(tmp[:8], uint64(p.CreatedAt))
	buf = append(buf, tmp[:8]...)
	binary.BigEndian.PutUint32(tmp[:4], uint32(len(p.Envelope)))
	buf = append(buf, tmp[:4]...)
	buf = append(buf, p.Envelope...)
	sum := sha256.Sum256(buf)
	buf = append(buf, sum[:pachCheckLen]...)
	return buf
}

func UnmarshalPacket(data []byte) (*Packet, error) {
	if len(data) < pachHeaderLen+pachCheckLen {
		return nil, errors.New("pacote curto demais")
	}
	body, check := data[:len(data)-pachCheckLen], data[len(data)-pachCheckLen:]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:pachCheckLen], check) {
		return nil, errors.New("soma de conferência não bate: pacote alterado ou corrompido")
	}
	if !bytes.Equal(body[:4], pachMagic) {
		return nil, errors.New("não é um pacote PACH")
	}
	if body[4] != pachVersion {
		return nil, fmt.Errorf("versão de protocolo não suportada: %d", body[4])
	}
	p := &Packet{Type: body[5], TTL: body[6]}
	copy(p.MsgID[:], body[8:24])
	p.FragIndex = binary.BigEndian.Uint16(body[24:26])
	p.FragTotal = binary.BigEndian.Uint16(body[26:28])
	p.CreatedAt = int64(binary.BigEndian.Uint64(body[28:36]))
	n := binary.BigEndian.Uint32(body[36:40])
	if int(n) != len(body)-pachHeaderLen {
		return nil, errors.New("tamanho do envelope não confere")
	}
	p.Envelope = append([]byte{}, body[pachHeaderLen:]...)
	if p.FragTotal == 0 || p.FragIndex >= p.FragTotal {
		return nil, errors.New("fragmentação inválida")
	}
	return p, nil
}

// SendMessage cifra+assina a mensagem para o destinatário e fragmenta em
// pacotes prontos para qualquer transporte.
func timeNowHour() int64 { return time.Now().Unix() / 3600 * 3600 }

func SendMessage(recipientPub, plain, signerPriv []byte, signerPass string, ttl byte) ([][]byte, [16]byte, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, id, err
	}
	env, err := sealKeySigned(recipientPub, plain, signerPriv, signerPass)
	if err != nil {
		return nil, id, err
	}
	total := (len(env) + maxFragment - 1) / maxFragment
	if total > 65535 {
		return nil, id, errors.New("mensagem grande demais")
	}
	now := time.Now().Unix() / 3600 * 3600 // hora cheia: menos metadado
	var out [][]byte
	for i := 0; i < total; i++ {
		lo, hi := i*maxFragment, (i+1)*maxFragment
		if hi > len(env) {
			hi = len(env)
		}
		p := &Packet{Type: pachTypeMsg, TTL: ttl, MsgID: id,
			FragIndex: uint16(i), FragTotal: uint16(total),
			CreatedAt: now, Envelope: env[lo:hi]}
		out = append(out, p.Marshal())
	}
	return out, id, nil
}

// Node é um participante: guarda pacotes, repassa (relé cego), descarta
// duplicados e remonta mensagens completas para si.
type Node struct {
	Seen     map[string]bool          // pacotes já vistos (anti-duplicado)
	Pending  map[string]map[uint16][]byte // msgID -> fragmentos
	Totals   map[string]uint16
	Store    [][]byte // pacotes guardados para carregar e repassar
	Received []string // ids de mensagens já entregues
}

func NewNode() *Node {
	return &Node{Seen: map[string]bool{}, Pending: map[string]map[uint16][]byte{},
		Totals: map[string]uint16{}}
}

func packetKey(p *Packet) string {
	return hex.EncodeToString(p.MsgID[:]) + "/" + fmt.Sprint(p.FragIndex)
}

// ReceivePacket processa um pacote vindo de qualquer caminho.
// Retorna o envelope remontado quando a mensagem fica completa.
func (n *Node) ReceivePacket(data []byte) (complete []byte, msgID [16]byte, duplicate bool, err error) {
	p, err := UnmarshalPacket(data)
	if err != nil {
		return nil, msgID, false, err
	}
	// Anti-abuso e anti-replay: pacote velho, futuro, gigante ou com
	// saltos demais é recusado antes de qualquer guarda.
	now := time.Now().Unix()
	if p.CreatedAt < now-7*24*3600 || p.CreatedAt > now+3600 {
		return nil, p.MsgID, false, errors.New("pacote expirado ou com data inválida: recusado")
	}
	if p.TTL > 32 || p.FragTotal == 0 || p.FragTotal > 2048 || p.FragIndex >= p.FragTotal {
		return nil, p.MsgID, false, errors.New("pacote fora dos limites do protocolo: recusado")
	}
	if len(n.Seen) > 100000 || len(n.Store) > 10000 {
		return nil, p.MsgID, false, errors.New("limite de guarda do nó atingido")
	}
	msgID = p.MsgID
	key := packetKey(p)
	if n.Seen[key] {
		return nil, msgID, true, nil // chegou por outro caminho: descarta
	}
	n.Seen[key] = true
	if p.TTL > 0 {
		relay := *p
		relay.TTL--
		n.Store = append(n.Store, relay.Marshal()) // guarda para repassar
	}
	idHex := hex.EncodeToString(p.MsgID[:])
	if n.Pending[idHex] == nil {
		n.Pending[idHex] = map[uint16][]byte{}
	}
	n.Pending[idHex][p.FragIndex] = p.Envelope
	n.Totals[idHex] = p.FragTotal
	if uint16(len(n.Pending[idHex])) < p.FragTotal {
		return nil, msgID, false, nil // ainda faltam fragmentos
	}
	for i := uint16(0); i < p.FragTotal; i++ {
		complete = append(complete, n.Pending[idHex][i]...)
	}
	delete(n.Pending, idHex)
	n.Received = append(n.Received, idHex)
	return complete, msgID, false, nil
}

// OpenMessage abre o envelope remontado com a chave privada do destinatário.
func OpenMessage(priv []byte, pass string, envelope, expectedSigner []byte) (plain []byte, signerFP string, signedAt int64, err error) {
	plain, signed, fp, ts, err := openKeyFull(priv, pass, envelope, expectedSigner)
	if err == nil && !signed {
		err = errors.New("mensagem sem assinatura: recusada pelo protocolo")
	}
	return plain, fp, ts, err
}

// ---- Pacote de transporte (.pach): vários pacotes num arquivo só ----
// Formato: "PACHB1" | quantidade(2) | [tamanho(4) + pacote]...
var pachBundleMagic = []byte("PACHB1")

func pachBundle(packets [][]byte) []byte {
	var out []byte
	out = append(out, pachBundleMagic...)
	var tmp [4]byte
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(packets)))
	out = append(out, tmp[:2]...)
	for _, p := range packets {
		binary.BigEndian.PutUint32(tmp[:4], uint32(len(p)))
		out = append(out, tmp[:4]...)
		out = append(out, p...)
	}
	return out
}

func pachUnbundle(data []byte) ([][]byte, error) {
	if len(data) < len(pachBundleMagic)+2 || !bytes.Equal(data[:len(pachBundleMagic)], pachBundleMagic) {
		// Arquivo de um pacote só também é aceito.
		if _, err := UnmarshalPacket(data); err == nil {
			return [][]byte{data}, nil
		}
		return nil, errors.New("não é um arquivo de conversa .pach")
	}
	rest := data[len(pachBundleMagic):]
	count := int(binary.BigEndian.Uint16(rest[:2]))
	rest = rest[2:]
	if count == 0 || count > 4096 {
		return nil, errors.New("arquivo .pach inválido")
	}
	var out [][]byte
	for i := 0; i < count; i++ {
		if len(rest) < 4 {
			return nil, errors.New("arquivo .pach cortado")
		}
		n := int(binary.BigEndian.Uint32(rest[:4]))
		rest = rest[4:]
		if n <= 0 || n > len(rest) {
			return nil, errors.New("arquivo .pach cortado")
		}
		out = append(out, append([]byte{}, rest[:n]...))
		rest = rest[n:]
	}
	return out, nil
}

// pachSendBundle cria o arquivo .pach de uma mensagem assinada.
func pachSendBundle(recipientPub, plain, signerPriv []byte, signerPass string) ([]byte, error) {
	packets, _, err := SendMessage(recipientPub, plain, signerPriv, signerPass, 8)
	if err != nil {
		return nil, err
	}
	return pachBundle(packets), nil
}

// pachReceiveBundle remonta e abre uma mensagem de um arquivo .pach.
// Retorna também quantos pacotes eram duplicados.
func pachReceiveBundle(priv []byte, pass string, data, expectedSigner []byte) (plain []byte, signerFP string, signedAt int64, dups int, err error) {
	packets, err := pachUnbundle(data)
	if err != nil {
		return nil, "", 0, 0, err
	}
	node := NewNode()
	var envelope []byte
	for _, raw := range packets {
		env, _, dup, rerr := node.ReceivePacket(raw)
		if rerr != nil {
			return nil, "", 0, dups, rerr
		}
		if dup {
			dups++
		}
		if env != nil {
			envelope = env
		}
	}
	if envelope == nil {
		return nil, "", 0, dups, errors.New("mensagem incompleta: faltam pacotes")
	}
	plain, signerFP, signedAt, err = OpenMessage(priv, pass, envelope, expectedSigner)
	return plain, signerFP, signedAt, dups, err
}
