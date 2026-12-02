type ProjectFile = { file: File; path: string };

const ignoredDirectories = new Set(['node_modules', '.git', '.venv', 'venv', 'dist', 'build', '__pycache__', '__MACOSX']);
const supported = /(?:\.(?:py|js|jsx|mjs|cjs)|(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|requirements[^/]*\.txt))$/i;

export async function readProjectFolder(root: FileSystemEntry): Promise<ProjectFile[]> {
  const files: ProjectFile[] = [];
  const pending = [root];
  let totalBytes = 0;
  let visited = 0;
  while (pending.length) {
    const entry = pending.pop()!;
    if (++visited > 10_000) throw new Error('This folder has too many entries. Choose a smaller folder.');
    if (entry.isDirectory) {
      if (ignoredDirectories.has(entry.name)) continue;
      const reader = (entry as FileSystemDirectoryEntry).createReader();
      while (true) {
        const entries = await new Promise<FileSystemEntry[]>((resolve, reject) => reader.readEntries(resolve, reject));
        if (!entries.length) break;
        if (pending.length + entries.length + visited > 10_000) {
          throw new Error('This folder has too many entries. Choose a smaller folder.');
        }
        pending.push(...entries);
      }
    } else if (entry.isFile && supported.test(entry.fullPath)) {
      const file = await new Promise<File>((resolve, reject) => (entry as FileSystemFileEntry).file(resolve, reject));
      totalBytes += file.size;
      if (files.length >= 1000 || totalBytes > 20 * 1024 * 1024) {
        throw new Error('Choose a smaller folder. Uploads support up to 1,000 files and 20 MiB.');
      }
      files.push({file, path: entry.fullPath.replace(/^\//, '')});
    }
  }
  return files.sort((a, b) => a.path.localeCompare(b.path));
}
