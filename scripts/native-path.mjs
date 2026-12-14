import path from 'node:path';

// This is a lexical check, not a grant or a filesystem existence test.
export function unsafeWindowsPathComponent(name) {
  return /[<>:"|?*\x00-\x1f]/.test(name) || /[. ]$/.test(name) ||
    /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/i.test(name);
}

export function isFullyQualifiedNativePath(value, platform = process.platform) {
  if (typeof value !== 'string' || !value.trim() || value.includes('\0')) return false;
  if (platform !== 'win32') return path.posix.isAbsolute(value);
  // Windows isAbsolute also accepts drive-current rooted paths. Require a
  // drive letter or an ordinary complete UNC server/share, never a device namespace.
  if (/^[\\/]{2}[?.][\\/]/.test(value)) return false;
  if (/^[A-Za-z]:[\\/]/.test(value)) {
    return !value.slice(3).split(/[\\/]+/).some(part => part && part !== '.' && part !== '..' && unsafeWindowsPathComponent(part));
  }
  const unc = /^[\\/]{2}([^\\/]+)[\\/]([^\\/]+)(?:[\\/]|$)/.exec(value);
  if (!unc || unsafeWindowsPathComponent(unc[1]) || unsafeWindowsPathComponent(unc[2])) return false;
  return !value.slice(unc[0].length).split(/[\\/]+/).some(part => part && part !== '.' && part !== '..' && unsafeWindowsPathComponent(part));
}

// Explicit CLI relative directories remain supported, but a Windows path
// anchored to the ambient drive or per-drive working directory is ambiguous.
export function isUnambiguousDirectoryInput(value, platform = process.platform) {
  if (typeof value !== 'string' || !value.trim() || value.includes('\0')) return false;
  if (platform !== 'win32') return true;
  if (path.win32.isAbsolute(value) || /^[A-Za-z]:/.test(value)) return isFullyQualifiedNativePath(value, platform);
  return !value.split(/[\\/]+/).some(part => part && part !== '.' && part !== '..' && unsafeWindowsPathComponent(part));
}
