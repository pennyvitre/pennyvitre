// Cross-check against @noble/post-quantum. Usage: node cross_check.mjs <path to slh-dsa.js> <cmd> ...
import { pathToFileURL } from 'node:url';
const [lib, cmd, ...a] = process.argv.slice(2);
const { slh_dsa_shake_128s: S } = await import(pathToFileURL(lib).href);
const hex = b => Buffer.from(b).toString('hex'), un = h => new Uint8Array(Buffer.from(h, 'hex'));
if (cmd === 'keygen') { const k = S.keygen(un(a[0])); console.log(hex(k.publicKey) + ' ' + hex(k.secretKey)); }
else if (cmd === 'sign') { console.log(hex(S.sign(un(a[0]), un(a[1]), { extraEntropy: false }))); }
else if (cmd === 'verify') { console.log(S.verify(un(a[0]), un(a[1]), un(a[2])) ? 'ok' : 'bad'); }
