import crypto from 'crypto';
import { EventEmitter } from 'events';

/**
 * Packet Cypher Action - Secure Packet Encryption/Decryption
 * 
 * Created by: antX (bad-antics)
 * Purpose: Encrypt, decrypt, and route packets with strong cryptography
 * Version: 1.0.0
 * License: MIT
 */

export interface CipherConfig {
  algorithm: 'aes-256-gcm' | 'chacha20-poly1305';
  keySize: 256 | 512;
  ivSize: 128;
  tagSize: 128;
}

export interface EncryptedPacket {
  id: string;
  ciphertext: Buffer;
  iv: Buffer;
  authTag: Buffer;
  timestamp: number;
  algorithm: string;
  version: string;
}

export interface DecryptedPacket {
  id: string;
  data: Buffer;
  timestamp: number;
  isValid: boolean;
}

/**
 * PacketCypher - Core encryption/decryption engine for packets
 */
export class PacketCypher {
  private config: CipherConfig;
  private key: Buffer;

  constructor(key: Buffer, config: Partial<CipherConfig> = {}) {
    this.config = {
      algorithm: 'aes-256-gcm',
      keySize: 256,
      ivSize: 128,
      tagSize: 128,
      ...config
    };

    if (key.length !== this.config.keySize / 8) {
      throw new Error(
        `Invalid key size. Expected ${this.config.keySize} bits, got ${key.length * 8} bits`
      );
    }

    this.key = key;
  }

  /**
   * Encrypt a packet
   */
  encryptPacket(data: Buffer, packetId?: string): EncryptedPacket {
    const id = packetId || crypto.randomUUID();
    const iv = crypto.randomBytes(this.config.ivSize / 8);

    const cipher = crypto.createCipheriv(
      this.config.algorithm,
      this.key,
      iv
    );

    let ciphertext = cipher.update(data);
    ciphertext = Buffer.concat([ciphertext, cipher.final()]);

    const authTag = cipher.getAuthTag();

    return {
      id,
      ciphertext,
      iv,
      authTag,
      timestamp: Date.now(),
      algorithm: this.config.algorithm,
      version: '1.0.0'
    };
  }

  /**
   * Decrypt a packet
   */
  decryptPacket(packet: EncryptedPacket): DecryptedPacket {
    try {
      const decipher = crypto.createDecipheriv(
        this.config.algorithm,
        this.key,
        packet.iv
      );

      decipher.setAuthTag(packet.authTag);

      let data = decipher.update(packet.ciphertext);
      data = Buffer.concat([data, decipher.final()]);

      return {
        id: packet.id,
        data,
        timestamp: packet.timestamp,
        isValid: true
      };
    } catch (error) {
      return {
        id: packet.id,
        data: Buffer.alloc(0),
        timestamp: packet.timestamp,
        isValid: false
      };
    }
  }

  /**
   * Generate a random key
   */
  static generateKey(keySize: number = 256): Buffer {
    return crypto.randomBytes(keySize / 8);
  }

  /**
   * Derive key from password using PBKDF2
   */
  static deriveKeyFromPassword(
    password: string,
    salt: Buffer = crypto.randomBytes(16),
    iterations: number = 100000
  ): { key: Buffer; salt: Buffer } {
    const key = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
    return { key, salt };
  }
}

/**
 * PacketRouter - Routes and processes packets with encryption
 */
export class PacketRouter extends EventEmitter {
  private cypher: PacketCypher;
  private packetQueue: Map<string, EncryptedPacket> = new Map();
  private processedPackets: Set<string> = new Set();

  constructor(key: Buffer, config?: Partial<CipherConfig>) {
    super();
    this.cypher = new PacketCypher(key, config);
  }

  /**
   * Process incoming packet (encrypt)
   */
  encryptAndQueue(data: Buffer, packetId?: string): string {
    const encrypted = this.cypher.encryptPacket(data, packetId);
    this.packetQueue.set(encrypted.id, encrypted);

    this.emit('packet:encrypted', {
      id: encrypted.id,
      size: data.length,
      timestamp: encrypted.timestamp
    });

    return encrypted.id;
  }

  /**
   * Process outgoing packet (decrypt)
   */
  decryptFromQueue(packetId: string): Buffer | null {
    const packet = this.packetQueue.get(packetId);
    if (!packet) {
      return null;
    }

    const decrypted = this.cypher.decryptPacket(packet);

    if (decrypted.isValid) {
      this.packetQueue.delete(packetId);
      this.processedPackets.add(packetId);

      this.emit('packet:decrypted', {
        id: packetId,
        size: decrypted.data.length,
        timestamp: decrypted.timestamp
      });

      return decrypted.data;
    }

    this.emit('packet:invalid', { id: packetId });
    return null;
  }

  /**
   * Get packet from queue without removing
   */
  getPacket(packetId: string): EncryptedPacket | null {
    return this.packetQueue.get(packetId) || null;
  }

  /**
   * Get all pending packets
   */
  getPendingPackets(): EncryptedPacket[] {
    return Array.from(this.packetQueue.values());
  }

  /**
   * Clear processed packets history
   */
  clearHistory(): void {
    this.processedPackets.clear();
  }

  /**
   * Get statistics
   */
  getStats() {
    return {
      pending: this.packetQueue.size,
      processed: this.processedPackets.size,
      queued: Array.from(this.packetQueue.keys())
    };
  }
}

/**
 * PacketChain - Chain multiple ciphers for layered encryption
 */
export class PacketChain {
  private ciphers: PacketCypher[] = [];

  constructor(keys: Buffer[], config?: Partial<CipherConfig>) {
    this.ciphers = keys.map(key => new PacketCypher(key, config));
  }

  /**
   * Encrypt through all layers
   */
  encryptLayers(data: Buffer, packetId?: string): EncryptedPacket {
    let packet: EncryptedPacket | null = null;
    let current = data;

    for (let i = 0; i < this.ciphers.length; i++) {
      const tempPacket = this.ciphers[i].encryptPacket(current, packetId);
      current = Buffer.concat([tempPacket.ciphertext, tempPacket.iv, tempPacket.authTag]);
      packet = tempPacket;
    }

    return packet!;
  }

  /**
   * Decrypt through all layers (in reverse)
   */
  decryptLayers(packet: EncryptedPacket): DecryptedPacket {
    let current = packet.ciphertext;

    for (let i = this.ciphers.length - 1; i >= 0; i--) {
      const decrypted = this.ciphers[i].decryptPacket({
        ...packet,
        ciphertext: current
      });

      if (!decrypted.isValid) {
        return decrypted;
      }

      current = decrypted.data;
    }

    return {
      id: packet.id,
      data: current,
      timestamp: packet.timestamp,
      isValid: true
    };
  }
}

// Example usage
export async function main(): Promise<void> {
  // Create a random key
  const key = PacketCypher.generateKey(256);

  // Initialize router
  const router = new PacketRouter(key);

  // Listen to events
  router.on('packet:encrypted', (info) => {
    console.log('✓ Packet encrypted:', info);
  });

  router.on('packet:decrypted', (info) => {
    console.log('✓ Packet decrypted:', info);
  });

  // Test encryption/decryption
  const testData = Buffer.from('Hello, Secure World!');
  const packetId = router.encryptAndQueue(testData);

  // Get encrypted packet
  const encrypted = router.getPacket(packetId);
  console.log('Encrypted packet:', encrypted?.id);

  // Decrypt packet
  const decrypted = router.decryptFromQueue(packetId);
  console.log('Decrypted data:', decrypted?.toString());

  // Display stats
  console.log('Router stats:', router.getStats());
}

if (require.main === module) {
  main().catch(console.error);
}
