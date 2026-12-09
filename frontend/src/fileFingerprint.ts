export const MAX_FILE_BYTES = 512 * 1024 * 1024

export interface FileFingerprint {
  sha256: string
  magic: string
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

export async function fingerprintFile(file: File): Promise<FileFingerprint> {
  if (!window.crypto?.subtle) {
    throw new Error('Браузер не дає порахувати хеш: відкрийте застосунок через HTTPS або localhost.')
  }
  if (file.size > MAX_FILE_BYTES) {
    throw new Error('Файл більший за 512 МБ — порахувати його хеш у браузері не вийде.')
  }
  const buffer = await file.arrayBuffer()
  const digest = await window.crypto.subtle.digest('SHA-256', buffer)
  return {
    sha256: toHex(new Uint8Array(digest)),
    magic: toHex(new Uint8Array(buffer.slice(0, 32))),
  }
}
