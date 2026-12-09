// Prebuild step: ensure docs-site serves the exact generated OpenAPI spec
// from gen/openapi and bundles Scalar's offline standalone JS (no runtime CDN).
import { copyFileSync, mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const DOCS_ROOT = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const REPO_ROOT = path.resolve(DOCS_ROOT, "..");

const SRC_SPEC = path.join(REPO_ROOT, "gen", "openapi", "workspace", "v1", "workspace.openapi.yaml");
const OUT_SPEC = path.join(DOCS_ROOT, "public", "openapi", "workspace-v1.yaml");

const SCALAR_STANDALONE_SRC = path.join(
  DOCS_ROOT,
  "node_modules",
  "@scalar",
  "api-reference",
  "dist",
  "browser",
  "standalone.js",
);
const SCALAR_OUT = path.join(DOCS_ROOT, "public", "scalar", "standalone.js");

mkdirSync(path.dirname(OUT_SPEC), { recursive: true });
copyFileSync(SRC_SPEC, OUT_SPEC);

mkdirSync(path.dirname(SCALAR_OUT), { recursive: true });
copyFileSync(SCALAR_STANDALONE_SRC, SCALAR_OUT);

console.log(`prepared OpenAPI spec -> ${path.relative(REPO_ROOT, OUT_SPEC)}`);
console.log(`copied Scalar bundle -> ${path.relative(REPO_ROOT, SCALAR_OUT)}`);
