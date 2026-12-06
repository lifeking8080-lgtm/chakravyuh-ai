import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Image as ImageIcon,
  Upload,
  Lock,
  RefreshCw,
  Trash2,
  Download,
  X,
  ChevronLeft,
  ChevronRight,
  Search,
  Loader2,
  AlertTriangle,
  CheckCircle2,
  EyeOff,
} from 'lucide-react';
import { apiBaseUrl, apiRequest, buildApiUrl, supabase } from '@/lib/supabase';
import type { AlbumPhotoRecord } from '@/lib/types';

interface PhotoAlbumProps {
  username: string;
}

interface UploadProgressItem {
  id: string;
  fileName: string;
  progress: number;
  status: 'uploading' | 'done' | 'error';
  error?: string;
}

const MAX_PHOTO_BYTES = 10 * 1024 * 1024;
const ALLOWED_MIME_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function readFileAsBase64AndDimensions(file: File): Promise<{
  base64: string;
  width: number | null;
  height: number | null;
}> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error(`Unable to read ${file.name}.`));
    reader.onload = () => {
      const dataUrl = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = dataUrl.indexOf(',');
      const base64 = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
      const img = new Image();
      img.onload = () => {
        resolve({
          base64,
          width: img.naturalWidth || null,
          height: img.naturalHeight || null,
        });
      };
      img.onerror = () => {
        resolve({ base64, width: null, height: null });
      };
      img.src = dataUrl;
    };
    reader.readAsDataURL(file);
  });
}

function uploadPhotoWithXhr(params: {
  url: string;
  token: string;
  body: Record<string, unknown>;
  onProgress: (percent: number) => void;
}): Promise<{ ok: boolean; photo?: AlbumPhotoRecord; error?: string }> {
  return new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', params.url, true);
    xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.setRequestHeader('Authorization', `Bearer ${params.token}`);

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && evt.total > 0) {
        const pct = Math.min(98, Math.round((evt.loaded / evt.total) * 100));
        params.onProgress(pct);
      }
    };

    xhr.onload = () => {
      params.onProgress(100);
      try {
        const parsed = JSON.parse(xhr.responseText || '{}') as {
          ok?: boolean;
          photo?: AlbumPhotoRecord;
          error?: string;
        };
        if (xhr.status >= 200 && xhr.status < 300 && parsed.photo) {
          resolve({ ok: true, photo: parsed.photo });
        } else {
          resolve({
            ok: false,
            error: parsed.error || `Upload failed with status ${xhr.status}`,
          });
        }
      } catch {
        resolve({ ok: false, error: `Unexpected server response (${xhr.status})` });
      }
    };

    xhr.onerror = () => {
      resolve({ ok: false, error: 'Network error while uploading photo.' });
    };

    xhr.send(JSON.stringify(params.body));
  });
}

export function PhotoAlbum({ username }: PhotoAlbumProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [photos, setPhotos] = useState<AlbumPhotoRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [statusMsg, setStatusMsg] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [captionInput, setCaptionInput] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [uploads, setUploads] = useState<UploadProgressItem[]>([]);
  const [lightboxIndex, setLightboxIndex] = useState<number | null>(null);
  const [confirmDeletePhoto, setConfirmDeletePhoto] = useState<AlbumPhotoRecord | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const fetchPhotos = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await apiRequest<{ photos: AlbumPhotoRecord[] }>('/api/album');
      if (!res.ok || !res.data) {
        setError(res.error || 'Unable to load your private photo album.');
        return;
      }
      setPhotos(res.data.photos || []);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchPhotos();
  }, [fetchPhotos]);

  const filteredPhotos = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return photos;
    return photos.filter(
      (p) =>
        p.file_name.toLowerCase().includes(q) ||
        (p.caption || '').toLowerCase().includes(q) ||
        p.mime_type.toLowerCase().includes(q)
    );
  }, [photos, searchQuery]);

  useEffect(() => {
    if (lightboxIndex === null) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setLightboxIndex(null);
      } else if (e.key === 'ArrowRight') {
        setLightboxIndex((idx) =>
          idx === null || filteredPhotos.length === 0
            ? null
            : (idx + 1) % filteredPhotos.length
        );
      } else if (e.key === 'ArrowLeft') {
        setLightboxIndex((idx) =>
          idx === null || filteredPhotos.length === 0
            ? null
            : (idx - 1 + filteredPhotos.length) % filteredPhotos.length
        );
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [lightboxIndex, filteredPhotos.length]);

  const handleFilesSelected = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setError('');
    setStatusMsg('');

    const { data: sessionData } = await supabase.auth.getSession();
    const token = sessionData.session?.access_token;
    if (!token) {
      setError('Active authenticated session required before uploading photos.');
      return;
    }

    const built = buildApiUrl(apiBaseUrl, '/api/album/upload');
    if (built.error || !built.url) {
      setError(built.error || 'Invalid upload endpoint URL.');
      return;
    }

    const files = Array.from(fileList);
    const captionToAttach = captionInput.trim();
    let successCount = 0;

    for (const file of files) {
      const uploadId = `up-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;

      if (!ALLOWED_MIME_TYPES.has(file.type)) {
        setUploads((prev) => [
          {
            id: uploadId,
            fileName: file.name,
            progress: 0,
            status: 'error',
            error: `Unsupported format (${file.type || 'unknown'}). Allowed: JPG, JPEG, PNG, WebP.`,
          },
          ...prev.slice(0, 7),
        ]);
        continue;
      }

      if (file.size > MAX_PHOTO_BYTES) {
        setUploads((prev) => [
          {
            id: uploadId,
            fileName: file.name,
            progress: 0,
            status: 'error',
            error: `File exceeds the 10 MB limit (${formatBytes(file.size)}).`,
          },
          ...prev.slice(0, 7),
        ]);
        continue;
      }

      setUploads((prev) => [
        { id: uploadId, fileName: file.name, progress: 5, status: 'uploading' },
        ...prev.slice(0, 7),
      ]);

      try {
        const { base64, width, height } = await readFileAsBase64AndDimensions(file);
        const result = await uploadPhotoWithXhr({
          url: built.url,
          token,
          body: {
            fileName: file.name,
            mimeType: file.type,
            caption: captionToAttach || undefined,
            dataBase64: base64,
            width,
            height,
          },
          onProgress: (pct) => {
            setUploads((prev) =>
              prev.map((u) => (u.id === uploadId ? { ...u, progress: pct } : u))
            );
          },
        });

        if (result.ok && result.photo) {
          successCount += 1;
          setPhotos((prev) => [result.photo!, ...prev]);
          setUploads((prev) =>
            prev.map((u) =>
              u.id === uploadId ? { ...u, progress: 100, status: 'done' } : u
            )
          );
        } else {
          setUploads((prev) =>
            prev.map((u) =>
              u.id === uploadId
                ? {
                    ...u,
                    status: 'error',
                    error: result.error || 'Upload failed.',
                  }
                : u
            )
          );
        }
      } catch (err) {
        setUploads((prev) =>
          prev.map((u) =>
            u.id === uploadId
              ? {
                  ...u,
                  status: 'error',
                  error: err instanceof Error ? err.message : 'Unable to process image.',
                }
              : u
          )
        );
      }
    }

    if (successCount > 0) {
      setCaptionInput('');
      setStatusMsg(`Uploaded ${successCount} private photo(s) to your isolated album.`);
    }
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleDownloadPhoto = async (photo: AlbumPhotoRecord) => {
    setDownloadingId(photo.id);
    setError('');
    try {
      const res = await apiRequest<{ ok: boolean; downloadUrl: string; fileName: string }>(
        `/api/album/${encodeURIComponent(photo.id)}/download`
      );
      if (!res.ok || !res.data?.downloadUrl) {
        setError(res.error || 'Unable to generate owner-signed download URL.');
        return;
      }
      const a = document.createElement('a');
      a.href = res.data.downloadUrl;
      a.download = res.data.fileName || photo.file_name;
      a.rel = 'noopener noreferrer';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    } finally {
      setDownloadingId(null);
    }
  };

  const handleConfirmDelete = async () => {
    if (!confirmDeletePhoto) return;
    const target = confirmDeletePhoto;
    setDeletingId(target.id);
    setError('');
    try {
      const res = await apiRequest<{ ok: boolean; deletedId: string }>(
        `/api/album/${encodeURIComponent(target.id)}`,
        { method: 'DELETE' }
      );
      if (!res.ok) {
        setError(res.error || 'Unable to delete photo.');
        return;
      }
      setPhotos((prev) => prev.filter((p) => p.id !== target.id));
      setConfirmDeletePhoto(null);
      setLightboxIndex(null);
      setStatusMsg(`Deleted "${target.file_name}" permanently from private storage.`);
    } finally {
      setDeletingId(null);
    }
  };

  const activeLightboxPhoto =
    lightboxIndex !== null && filteredPhotos[lightboxIndex]
      ? filteredPhotos[lightboxIndex]
      : null;

  return (
    <div className="space-y-6">
      {/* Strict Owner-Only Isolation Banner */}
      <div className="p-4 rounded-2xl bg-cyan-500/10 border border-cyan-500/25 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
        <div className="flex items-start gap-3">
          <div className="p-2 rounded-xl bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 shrink-0">
            <Lock className="w-4 h-4" />
          </div>
          <div>
            <div className="font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              Private Owner-Only Photo Album
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 text-[10px] font-bold">
                <EyeOff className="w-3 h-3" />
                ZERO ADMIN ACCESS
              </span>
            </div>
            <p className="text-slate-600 dark:text-slate-300 mt-0.5">
              Photos uploaded by <strong>@{username}</strong> are stored in private bucket{' '}
              <code className="font-mono">user-albums</code> with strict PostgreSQL &amp; Storage RLS
              owner isolation. Administrators cannot inspect or list your photos, and images are never
              forwarded to AI providers.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void fetchPhotos()}
          disabled={loading}
          className="px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5 shrink-0"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Album
        </button>
      </div>

      {/* Upload Dropzone */}
      <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-bold text-base flex items-center gap-2">
              <ImageIcon className="w-4 h-4 text-cyan-500" />
              Upload Private Photos
            </h2>
            <p className="text-xs text-slate-500">
              Accepted formats: JPG, JPEG, PNG, WebP (magic-byte verified on server, max 10 MB per photo)
            </p>
          </div>
          <input
            type="text"
            value={captionInput}
            onChange={(e) => setCaptionInput(e.target.value)}
            maxLength={240}
            placeholder="Optional caption for this upload..."
            className="w-full sm:w-72 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            void handleFilesSelected(e.dataTransfer.files);
          }}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') fileInputRef.current?.click();
          }}
          className={`rounded-2xl border-2 border-dashed p-8 text-center cursor-pointer transition-colors ${
            dragActive
              ? 'border-cyan-500 bg-cyan-500/10'
              : 'border-slate-300 dark:border-slate-700 hover:border-cyan-500/60 bg-slate-50/70 dark:bg-slate-950/60'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".jpg,.jpeg,.png,.webp,image/jpeg,image/png,image/webp"
            multiple
            className="hidden"
            onChange={(e) => void handleFilesSelected(e.target.files)}
          />
          <Upload className="w-8 h-8 mx-auto text-cyan-500 mb-2" />
          <div className="text-sm font-semibold">
            Drag &amp; drop photos here, or click to browse
          </div>
          <div className="text-xs text-slate-500 mt-1">
            Supports batch multi-file upload &bull; Signed private URLs expire after 5 minutes
          </div>
        </div>

        {uploads.length > 0 && (
          <div className="space-y-2">
            {uploads.map((up) => (
              <div
                key={up.id}
                className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium truncate">{up.fileName}</span>
                  {up.status === 'uploading' && (
                    <span className="font-mono text-cyan-600 dark:text-cyan-400">
                      {up.progress}%
                    </span>
                  )}
                  {up.status === 'done' && (
                    <span className="text-emerald-600 dark:text-emerald-400 inline-flex items-center gap-1 font-semibold">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Uploaded
                    </span>
                  )}
                  {up.status === 'error' && (
                    <span className="text-red-600 dark:text-red-400 font-semibold">Failed</span>
                  )}
                </div>
                {up.status === 'uploading' && (
                  <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-cyan-500 transition-all duration-150"
                      style={{ width: `${up.progress}%` }}
                    />
                  </div>
                )}
                {up.error && <p className="text-[11px] text-red-500">{up.error}</p>}
              </div>
            ))}
          </div>
        )}
      </div>

      {error && (
        <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-700 dark:text-red-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {statusMsg && (
        <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Search & Responsive Gallery */}
      <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="font-bold text-base">Your Gallery ({filteredPhotos.length})</h3>
            <p className="text-xs text-slate-500">
              Click any photo to open fullscreen lightbox, inspect details, download, or delete.
            </p>
          </div>
          <div className="relative w-full sm:w-64">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search caption or filename..."
              className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs focus:outline-none focus:border-cyan-500"
            />
          </div>
        </div>

        {loading ? (
          <div className="py-12 flex items-center justify-center gap-2 text-xs text-slate-500">
            <Loader2 className="w-4 h-4 animate-spin text-cyan-500" />
            Loading private photo album...
          </div>
        ) : filteredPhotos.length === 0 ? (
          <div className="py-12 text-center rounded-xl border border-dashed border-slate-300 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50">
            <ImageIcon className="w-8 h-8 mx-auto text-slate-400 mb-2" />
            <div className="text-sm font-semibold">No photos in your private album yet</div>
            <p className="text-xs text-slate-500 mt-1">
              Upload JPG, PNG, or WebP images above to create your isolated personal gallery.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-4">
            {filteredPhotos.map((photo, idx) => (
              <div
                key={photo.id}
                className="group rounded-2xl overflow-hidden border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 flex flex-col"
              >
                <button
                  type="button"
                  onClick={() => setLightboxIndex(idx)}
                  className="relative aspect-square w-full overflow-hidden bg-slate-200 dark:bg-slate-900 focus:outline-none"
                >
                  {photo.signed_url ? (
                    <img
                      src={photo.signed_url}
                      alt={photo.caption || photo.file_name}
                      loading="lazy"
                      className="w-full h-full object-cover group-hover:scale-105 transition-transform duration-200"
                    />
                  ) : (
                    <div className="w-full h-full flex items-center justify-center text-xs text-slate-400">
                      Signed URL expired
                    </div>
                  )}
                </button>
                <div className="p-3 space-y-2 flex-1 flex flex-col justify-between">
                  <div>
                    <div className="text-xs font-semibold truncate" title={photo.caption || photo.file_name}>
                      {photo.caption || photo.file_name}
                    </div>
                    <div className="text-[11px] text-slate-500 flex items-center justify-between mt-0.5">
                      <span>{formatBytes(photo.size_bytes)}</span>
                      {photo.width && photo.height && (
                        <span className="font-mono">
                          {photo.width}&times;{photo.height}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center justify-between pt-1 border-t border-slate-200 dark:border-slate-800">
                    <span className="text-[10px] text-slate-400">
                      {new Date(photo.created_at).toLocaleDateString()}
                    </span>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        disabled={downloadingId === photo.id}
                        onClick={() => void handleDownloadPhoto(photo)}
                        title="Download original photo"
                        className="p-1.5 rounded-lg text-slate-500 hover:text-cyan-500 hover:bg-cyan-500/10"
                      >
                        {downloadingId === photo.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Download className="w-3.5 h-3.5" />
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmDeletePhoto(photo)}
                        title="Delete photo"
                        className="p-1.5 rounded-lg text-slate-500 hover:text-red-500 hover:bg-red-500/10"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Delete Confirmation Modal */}
      {confirmDeletePhoto && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="max-w-sm w-full rounded-2xl bg-white dark:bg-slate-900 border border-red-500/35 p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-red-500/15 text-red-500">
                <Trash2 className="w-5 h-5" />
              </div>
              <div>
                <h4 className="font-bold text-sm">Delete Private Photo?</h4>
                <p className="text-xs text-slate-500">Permanent owner-authorized deletion</p>
              </div>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300">
              Are you sure you want to permanently remove{' '}
              <strong>{confirmDeletePhoto.caption || confirmDeletePhoto.file_name}</strong> from your
              private storage? This cannot be undone.
            </p>
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={deletingId === confirmDeletePhoto.id}
                onClick={() => setConfirmDeletePhoto(null)}
                className="px-3.5 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deletingId === confirmDeletePhoto.id}
                onClick={() => void handleConfirmDelete()}
                className="px-3.5 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                {deletingId === confirmDeletePhoto.id && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                )}
                Delete Permanently
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Fullscreen Lightbox Modal */}
      {activeLightboxPhoto && (
        <div className="fixed inset-0 z-50 bg-slate-950/95 backdrop-blur-md flex flex-col">
          <div className="flex items-center justify-between px-4 sm:px-6 h-14 border-b border-slate-800 text-white">
            <div className="min-w-0">
              <div className="text-sm font-semibold truncate">
                {activeLightboxPhoto.caption || activeLightboxPhoto.file_name}
              </div>
              <div className="text-[11px] text-slate-400">
                {activeLightboxPhoto.file_name} &bull; {formatBytes(activeLightboxPhoto.size_bytes)}
                {activeLightboxPhoto.width && activeLightboxPhoto.height
                  ? ` • ${activeLightboxPhoto.width}×${activeLightboxPhoto.height}`
                  : ''}
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                disabled={downloadingId === activeLightboxPhoto.id}
                onClick={() => void handleDownloadPhoto(activeLightboxPhoto)}
                className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                Download
              </button>
              <button
                type="button"
                onClick={() => setConfirmDeletePhoto(activeLightboxPhoto)}
                className="px-3 py-1.5 rounded-lg bg-red-600/90 hover:bg-red-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Delete
              </button>
              <button
                type="button"
                onClick={() => setLightboxIndex(null)}
                className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white"
                title="Close (Esc)"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="flex-1 relative flex items-center justify-center p-4 overflow-hidden">
            {filteredPhotos.length > 1 && (
              <button
                type="button"
                onClick={() =>
                  setLightboxIndex((idx) =>
                    idx === null
                      ? null
                      : (idx - 1 + filteredPhotos.length) % filteredPhotos.length
                  )
                }
                className="absolute left-4 p-3 rounded-full bg-slate-900/80 hover:bg-slate-800 text-white border border-slate-700"
                title="Previous (Left Arrow)"
              >
                <ChevronLeft className="w-5 h-5" />
              </button>
            )}

            {activeLightboxPhoto.signed_url ? (
              <img
                src={activeLightboxPhoto.signed_url}
                alt={activeLightboxPhoto.caption || activeLightboxPhoto.file_name}
                className="max-h-full max-w-full object-contain rounded-xl shadow-2xl"
              />
            ) : (
              <div className="text-sm text-slate-400">
                Signed URL expired. Click Refresh Album to obtain a new temporary view URL.
              </div>
            )}

            {filteredPhotos.length > 1 && (
              <button
                type="button"
                onClick={() =>
                  setLightboxIndex((idx) =>
                    idx === null ? null : (idx + 1) % filteredPhotos.length
                  )
                }
                className="absolute right-4 p-3 rounded-full bg-slate-900/80 hover:bg-slate-800 text-white border border-slate-700"
                title="Next (Right Arrow)"
              >
                <ChevronRight className="w-5 h-5" />
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
