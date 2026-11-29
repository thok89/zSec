/** Frontend helpers for UX only. Server validation and authorisation remain mandatory. */
export function displayName(value: unknown, maxLength = 200): string {
  if (typeof value !== 'string') throw new Error('invalid_name');
  const normalized = value.normalize('NFC').trim();
  if (!normalized || [...normalized].length > maxLength || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(normalized)) throw new Error('invalid_name');
  return normalized;
}
export function uuidText(value: unknown): string {
  if (typeof value !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value)) throw new Error('invalid_uuid');
  return value.toLowerCase();
}
export function hasPermission(scopes: readonly string[], ...required: string[]): boolean {
  return required.every(scope => scopes.includes(scope));
}
export function fileSizeAllowed(file: Pick<File, 'size'>, maximum: number): boolean {
  return Number.isSafeInteger(file.size) && file.size >= 0 && Number.isSafeInteger(maximum) && maximum > 0 && file.size <= maximum;
}
export type SecurityErrorCode = 'invalid_request' | 'payload_too_large' | 'unsupported_media_type' | 'authentication_required' | 'forbidden' | 'rate_limited' | 'security_dependency_unavailable' | 'unknown_error';
const codes = new Set<SecurityErrorCode>(['invalid_request','payload_too_large','unsupported_media_type','authentication_required','forbidden','rate_limited','security_dependency_unavailable']);
export function securityErrorCode(body: unknown): SecurityErrorCode {
  if (typeof body === 'object' && body !== null && 'error' in body && typeof body.error === 'string' && codes.has(body.error as SecurityErrorCode)) return body.error as SecurityErrorCode;
  return 'unknown_error';
}
/** For rendering as text in frameworks that do not escape by default. Never double-encode React text. */
export function escapeHtmlText(value: string): string {
  const map: Record<string,string> = {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#x27;'};
  return value.replace(/[&<>"']/g, c => map[c] ?? c);
}
