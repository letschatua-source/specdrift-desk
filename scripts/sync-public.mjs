import { copyFile, mkdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEST_DIR = path.join(ROOT, "public", "lib");

const COPIES = [
  [
    path.join(ROOT, "packages", "oaw-sly-sanitizer", "index.js"),
    path.join(DEST_DIR, "oaw-sly-sanitizer.js"),
  ],
  [
    path.join(ROOT, "src", "lib", "diffEngine.js"),
    path.join(DEST_DIR, "diffEngine.js"),
  ],
  [
    path.join(ROOT, "src", "lib", "presets.js"),
    path.join(DEST_DIR, "presets.js"),
  ],
  [
    path.join(ROOT, "src", "lib", "workspaceCore.js"),
    path.join(DEST_DIR, "workspaceCore.js"),
  ],
  [
    path.join(ROOT, "src", "lib", "cryptoReceipt.js"),
    path.join(DEST_DIR, "cryptoReceipt.js"),
  ],
];

await mkdir(DEST_DIR, { recursive: true });
for (const [src, dest] of COPIES) {
  await copyFile(src, dest);
}
