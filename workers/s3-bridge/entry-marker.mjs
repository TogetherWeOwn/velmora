export const ENTRY_HEADER = "x-velmora-entry";
export const WEBDAV = "webdav";
export const MGMT = "mgmt";

export function marked(request, value) {
  if (value === null && !request.headers.has(ENTRY_HEADER)) {
    return request;
  }
  const headers = new Headers(request.headers);
  headers.delete(ENTRY_HEADER);
  if (value !== null) {
    headers.set(ENTRY_HEADER, value);
  }
  return new Request(request, { headers });
}
