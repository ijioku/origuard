import sys,re
L=open(sys.argv[1],encoding='utf-8').read().split('\n')
mark='# ^' if sys.argv[1].endswith('.py') else '// ^'
for i,l in enumerate(L[:-1]):
    t=l.strip()
    if not t or t.startswith('//') or t.startswith('#') and mark=='# ^' : continue
    if not L[i+1].strip().startswith(mark): print(i+1, t[:80])
