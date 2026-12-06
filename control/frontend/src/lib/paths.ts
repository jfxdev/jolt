export function joinPath(base: string, relative: string): string {
  return [base, relative].filter(Boolean).join("/");
}

export function folderURL(folder: { node_id: string; mount_id: string; path: string }) {
  const query = folder.path ? `?${new URLSearchParams({ path: folder.path })}` : "";
  return `/nodes/${encodeURIComponent(folder.node_id)}/mounts/${encodeURIComponent(folder.mount_id)}${query}`;
}

/**
 * Returns the path relative to a grant's base, or null when the path lies
 * outside the grant. An empty base means the value is already relative.
 */
export function relativeToGrant(
  value: string,
  base: string,
): string | null {
  if (!base) return value || "";
  if (value === base) return "";
  return value.startsWith(`${base}/`) ? value.slice(base.length + 1) : null;
}

/**
 * Drops every entry that lies inside another selected folder: removing the
 * folder already removes it, and a separate request for it would race the
 * folder's and fail.
 */
export function withoutNested<T extends { path: string; type: string }>(entries: T[]): T[] {
  const folders = entries.filter((entry) => entry.type === "directory").map((entry) => `${entry.path}/`);
  return entries.filter((entry) => !folders.some((folder) => entry.path.startsWith(folder)));
}
