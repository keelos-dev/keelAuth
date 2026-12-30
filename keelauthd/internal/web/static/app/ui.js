// Small pieces the pages share. Most are keelOS's kit (kit.js and kit.css: sizes, toast, Spinner,
// ask, Dialog, FormDialog), a copy that tools/kit/sync.sh brings and the build checks: change
// those in keelOS, not here; keel's and keelAuth's pages look and behave alike. keelAuth's own follow.
export { Bar, Dialog, FormDialog, KV, Reveal, Spinner, ask, askText, fsize, gib, loadCSS, mib, toast } from "./kit.js";
