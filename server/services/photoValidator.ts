export type SupportedAlbumMime = 'image/jpeg' | 'image/png' | 'image/webp';

export interface VerifiedPhotoPayload {
  buffer: Buffer;
  detectedMime: SupportedAlbumMime;
  extension: 'jpg' | 'png' | 'webp';
  sizeBytes: number;
}

export const MAX_ALBUM_PHOTO_BYTES = 10 * 1024 * 1024; // 10 MB

export function detectImageMagicBytes(buffer: Buffer): {
  mime: SupportedAlbumMime;
  ext: 'jpg' | 'png' | 'webp';
} | null {
  if (!buffer || buffer.length < 12) return null;

  // JPEG: FF D8 FF
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { mime: 'image/jpeg', ext: 'jpg' };
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return { mime: 'image/png', ext: 'png' };
  }

  // WEBP: "RIFF" .... "WEBP"
  if (
    buffer[0] === 0x52 &&
    buffer[1] === 0x49 &&
    buffer[2] === 0x46 &&
    buffer[3] === 0x46 &&
    buffer[8] === 0x57 &&
    buffer[9] === 0x45 &&
    buffer[10] === 0x42 &&
    buffer[11] === 0x50
  ) {
    return { mime: 'image/webp', ext: 'webp' };
  }

  return null;
}

export function validateAlbumUploadBase64(params: {
  dataBase64: string;
  declaredMime?: string;
}): VerifiedPhotoPayload {
  const raw = (params.dataBase64 || '').trim();
  if (!raw) {
    throw new Error('Image payload is empty.');
  }

  const stripped = raw.replace(/^data:image\/[a-zA-Z0-9.+-]+;base64,/, '');
  if (!/^[A-Za-z0-9+/=\s]+$/.test(stripped)) {
    throw new Error('Invalid base64 image encoding.');
  }

  const buffer = Buffer.from(stripped, 'base64');
  if (buffer.length === 0) {
    throw new Error('Decoded image file is empty.');
  }
  if (buffer.length > MAX_ALBUM_PHOTO_BYTES) {
    throw new Error('Photo exceeds the 10 MB maximum file size limit.');
  }

  const detected = detectImageMagicBytes(buffer);
  if (!detected) {
    throw new Error(
      'Unsupported or unsafe file signature. Only authentic JPG/JPEG, PNG, and WebP images are permitted.'
    );
  }

  if (params.declaredMime) {
    const normalizedDeclared = params.declaredMime.trim().toLowerCase();
    const compatible =
      normalizedDeclared === detected.mime ||
      (detected.mime === 'image/jpeg' && normalizedDeclared === 'image/jpg');
    if (!compatible) {
      throw new Error(
        `File signature (${detected.mime}) does not match declared MIME type (${normalizedDeclared}).`
      );
    }
  }

  return {
    buffer,
    detectedMime: detected.mime,
    extension: detected.ext,
    sizeBytes: buffer.length,
  };
}
