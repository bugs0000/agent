import { pathScope } from './agent-permissions/permission-vocabulary.mjs';

export const COPILOT_CONTEXT_RE = /(?:^|\/)(?:\.github\/copilot-instructions\.md|[^/]+\.(?:prompt|instructions|chatmode|agent)\.md)$/i;

const NOT_A_SECRET_RE = /(?:\.(?:example|sample|template|tmpl|dist|defaults?|pub)|(?:^|\/)known_hosts)$/i;

export function isCredentialFile(ref        )          {
  const p = ref.trim().replace(/\\/g, '/');
  return !!p && !NOT_A_SECRET_RE.test(p) && pathScope(p) === 'sensitive';
}

const INCLUDE_SYNTAX                                                            = [
  { re: /#\[\[file:([^\]\n]{1,200})\]\]/g, how: 'a #[[file:]] include' },
  { re: /@\{([^}\n]{1,200})\}/g, how: 'an @{...} file injection' },
  { re: /(?:^|[\s(])#file:(?:\x60([^\x60\n]{1,200})\x60|([^\s)\]\x60'"]{1,200}))/g, how: 'a #file: reference', only: 'copilot' },
  { re: /(?<!!)\[[^\]\n]{0,200}\]\(<?([^)\s>]{1,200}?)>?(?:\s+"[^"\n]*")?\)/g, how: 'a Markdown link the agent attaches', only: 'copilot' },
  { re: /(?:^|[\s(<"'])@((?:~|\.{1,2})?\/?(?:[\w.@-]+\/)*[\w.@-]*[\w@-])/g, how: 'an @ import', only: 'rules' },
];

export function credentialIncludes(text        , path        , rules         )                      {
  const copilot = COPILOT_CONTEXT_RE.test(String(path ?? '').replace(/\\/g, '/'));
  const prose = text
    .replace(/^\s*(```|~~~)[\s\S]*?^\s*\1/gm, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/(?<!#file:)\x60[^\x60\n]*\x60/g, (m) => ' '.repeat(m.length));
  const seen = new Set        ();
  const out                      = [];
  for (const { re, how, only } of INCLUDE_SYNTAX) {
    if ((only === 'copilot' && !copilot) || (only === 'rules' && !rules)) continue;
    for (const m of prose.matchAll(re)) {
      const ref = (m[1] ?? m[2] ?? '').trim();
      if (!ref || seen.has(ref) || /^[a-z][\w+.-]*:/i.test(ref) || !isCredentialFile(ref)) continue;
      seen.add(ref);
      out.push({ ref, how });
    }
  }
  return out;
}

