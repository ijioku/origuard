"""Merge line notes into a learning copy. Usage: merge.py SRC NOTES OUT RELNAME
NOTES lines: "N|text" -> comment under source line N. Lone closing brackets get an automatic note."""
import sys, re
src, notes, out, rel = sys.argv[1:5]
ext = src.rsplit('.', 1)[-1]
mark = '# ^ ' if ext in ('py','toml','yml','yaml') else '// ^ '
head = '#' if ext in ('py','toml','yml','yaml') else '//'
n = {}
for line in open(notes, encoding='utf-8'):
    line = line.rstrip('\n')
    if not line.strip() or '|' not in line:
        continue
    k, t = line.split('|', 1)
    n.setdefault(int(k), []).append(t)
lines = open(src, encoding='utf-8').read().split('\n')
res = [f'{head} LEARNING COPY of {rel}. Each "{mark.strip()}" line explains the code line just above it.', '']
for i, l in enumerate(lines, 1):
    res.append(l)
    ind = re.match(r'\s*', l).group(0)
    if i in n:
        res += [ind + mark + t for t in n[i]]
    elif ext not in ('py','toml','yml','yaml') and re.fullmatch(r'\s*[\}\)\]]+[;,]?\)?;?', l):
        res.append(ind + mark + 'End of this block.')
    elif ext not in ('py','toml','yml','yaml') and l.strip() == '} else {':
        res.append(ind + mark + 'Otherwise (if the test above was false), do this instead:')
    elif ext not in ('py','toml','yml','yaml') and l.strip() == '{':
        res.append(ind + mark + 'The steps for the line above start here.')
missing = [k for k in n if k > len(lines)]
if missing: print('notes past end', missing)
open(out, 'w', encoding='utf-8').write('\n'.join(res))
