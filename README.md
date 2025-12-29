# Packet Cypher Action

Secure packet encryption, decryption, and routing for P2P applications. High-performance cryptographic packet processing with AES-256-GCM encryption.

## 🎯 Features

- **AES-256-GCM Encryption** - Industry-standard authenticated encryption
- **Packet Routing** - Queue and process encrypted packets
- **Layered Encryption** - Support for multi-layer encryption chains
- **Event-Driven** - EventEmitter-based architecture
- **Key Derivation** - PBKDF2 password-based key derivation
- **Performance Optimized** - Minimal overhead packet processing

## 🚀 Quick Start

```typescript
import { PacketCypher, PacketRouter } from 'packet-cypher-action';

// Generate or load encryption key
const key = PacketCypher.generateKey(256);

// Create router for packet handling
const router = new PacketRouter(key);

// Encrypt packet
const data = Buffer.from('sensitive data');
const packetId = router.encryptAndQueue(data);

// Decrypt packet
const decrypted = router.decryptFromQueue(packetId);
console.log(decrypted.toString()); // 'sensitive data'
```

## 📦 Core Classes

### PacketCypher
Low-level encryption/decryption engine.

```typescript
const key = PacketCypher.generateKey(256);
const cypher = new PacketCypher(key);

// Encrypt
const encrypted = cypher.encryptPacket(Buffer.from('hello'));

// Decrypt
const decrypted = cypher.decryptPacket(encrypted);
```

### PacketRouter
High-level packet queue and routing.

```typescript
const router = new PacketRouter(key);

// Queue and encrypt
const id = router.encryptAndQueue(data);

// Get pending packets
const pending = router.getPendingPackets();

// Decrypt and process
const decrypted = router.decryptFromQueue(id);

// Statistics
console.log(router.getStats());
```

### PacketChain
Multi-layer encryption for enhanced security.

```typescript
const keys = [key1, key2, key3];
const chain = new PacketChain(keys);

// Encrypt through all layers
const encrypted = chain.encryptLayers(data);

// Decrypt through all layers
const decrypted = chain.decryptLayers(encrypted);
```

## 🔐 Security

- **Algorithm**: AES-256-GCM (256-bit AES with Galois/Counter Mode)
- **IV Size**: 128 bits (randomly generated per packet)
- **Auth Tag**: 128 bits (prevents tampering)
- **Key Derivation**: PBKDF2-SHA256 with 100,000 iterations

## 📚 API Reference

### PacketCypher

```typescript
// Static methods
static generateKey(keySize?: number): Buffer
static deriveKeyFromPassword(password: string, salt?: Buffer, iterations?: number): { key: Buffer; salt: Buffer }

// Instance methods
encryptPacket(data: Buffer, packetId?: string): EncryptedPacket
decryptPacket(packet: EncryptedPacket): DecryptedPacket
```

### PacketRouter extends EventEmitter

```typescript
// Methods
encryptAndQueue(data: Buffer, packetId?: string): string
decryptFromQueue(packetId: string): Buffer | null
getPacket(packetId: string): EncryptedPacket | null
getPendingPackets(): EncryptedPacket[]
getStats(): { pending: number; processed: number; queued: string[] }
clearHistory(): void

// Events
on('packet:encrypted', handler)
on('packet:decrypted', handler)
on('packet:invalid', handler)
```

### PacketChain

```typescript
// Methods
encryptLayers(data: Buffer, packetId?: string): EncryptedPacket
decryptLayers(packet: EncryptedPacket): DecryptedPacket
```

## 🔌 Integration with P2P Chatter

Packet Cypher Action is designed to work seamlessly with P2P Chatter:

```typescript
import { P2PChatter } from 'p2p-chatter';
import { PacketRouter } from 'packet-cypher-action';

const app = new P2PChatter();
const router = new PacketRouter(encryptionKey);

// Before sending over P2P network
const messageBuffer = Buffer.from(message);
const packetId = router.encryptAndQueue(messageBuffer);
const encryptedPacket = router.getPacket(packetId);

// Send encryptedPacket over P2P network...

// After receiving
const decrypted = router.decryptFromQueue(packetId);
```

## 💾 Installation

```bash
npm install packet-cypher-action
```

## 🧪 Testing

```bash
npm test
npm run build
npm run dev
```

## 📊 Performance

- **Encryption Speed**: ~1000+ MB/s (on modern hardware)
- **Memory Overhead**: Minimal (one IV and auth tag per packet)
- **Latency**: <1ms for typical packets

## 🔗 Related Projects

- [P2P Chatter](https://github.com/bad-antics/p2p-chatter) - P2P encrypted messaging
- [Session Messenger](https://getsession.org/) - Privacy-focused messaging (inspiration)

## 📄 License

MIT License - Copyright (c) 2025 antX (bad-antics)

See LICENSE file for details.

## 👨‍💻 Author

**antX (bad-antics)**

---

**Version**: 1.0.0  
**Status**: Production Ready  
**Last Updated**: December 29, 2025
