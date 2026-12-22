export function emptyListing() {
  return { folders: [], files: [], next: null, used: new Set() };
}

export function takeMoreToken(listing) {
  const token = listing.next;
  if (!token || listing.used.has(token)) return null;
  listing.used.add(token);
  return token;
}

export function mergePage(listing, out, { more, prefix }) {
  if (!more) {
    listing.folders = [];
    listing.files = [];
    listing.used = new Set();
  }
  const folders = new Set(listing.folders);
  for (const p of out.folders) {
    if (!folders.has(p)) {
      folders.add(p);
      listing.folders.push(p);
    }
  }
  const keys = new Set(listing.files.map((f) => f.key));
  for (const f of out.files) {
    if (f.key === prefix || keys.has(f.key)) continue;
    keys.add(f.key);
    listing.files.push(f);
  }
  listing.next = out.truncated && out.next ? out.next : null;
  if (listing.next && listing.used.has(listing.next)) listing.next = null;
}

export function releaseToken(listing, token) {
  listing.used.delete(token);
}
