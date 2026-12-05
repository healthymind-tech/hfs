#!/usr/bin/env python3
"""Find app.css rules whose every selector references a class used nowhere.
usage: dead_css.py <repo> [<css path>] [--apply]  (prints stats; --apply removes the dead rules)"""
import re, sys, os, glob
repo=sys.argv[1]; apply='--apply' in sys.argv
css_path=os.path.join(repo,sys.argv[2] if len(sys.argv)>2 and not sys.argv[2].startswith('-') else 'crates/ui/assets/app.css')
css=open(css_path).read()
# corpus of usage
corpus=[]
for pat in ['crates/*/templates/**/*.html','crates/*/assets/**/*.js','crates/*/ui-assets/**/*.js','crates/*/ui-assets/**/*.html','crates/*/e2e/**/*.ts','crates/*/src/**/*.rs','crates/ui-chrome/templates/**/*.html','crates/*/static/**/*.js']:
    for f in glob.glob(os.path.join(repo,pat),recursive=True):
        try: corpus.append(open(f,errors='ignore').read())
        except: pass
text='\n'.join(corpus)
tokens=set(re.findall(r'[A-Za-z0-9_-]+',text))
# JS may build classes by concatenation: collect prefixes like "foo--" "foo__"
prefixes=set(re.findall(r'["\']([a-z][a-z0-9-]*(?:--|__|-))["\']\s*\+',text))
prefixes|={t for t in tokens if (t.endswith('--') or t.endswith('__')) or (len(t)>=7 and t[-1]=='-')}
prefixes|=set(re.findall(r'([a-z][a-z0-9_-]{4,})(?:\{\{|\{\}|\$\{)',text))
prefixes|={'cm-','ͼ','htmx-'}
def used(cls):
    if cls in tokens: return True
    return any(cls.startswith(p) for p in prefixes)
# parse css: simple brace-aware scanner keeping at-rules
out=[]; i=0; n=len(css); removed=0; total=0; removed_lines=0
def scan_block(s):
    """yield (start,end,selector) of qualified rules at this level, recursing into @media/@layer/@supports"""
    res=[]; i=0; L=len(s)
    while i<L:
        if s.startswith('/*',i):
            j=s.find('*/',i+2); i=(j+2) if j>=0 else L; continue
        if s[i].isspace(): i+=1; continue
        # read prelude
        j=i; depth=0
        while j<L and s[j] not in '{;':
            if s.startswith('/*',j):
                k=s.find('*/',j+2); j=(k+2) if k>=0 else L; continue
            j+=1
        if j>=L: break
        if s[j]==';': i=j+1; continue
        prelude=s[i:j].strip()
        # find matching brace
        k=j+1; d=1
        while k<L and d:
            if s.startswith('/*',k):
                m=s.find('*/',k+2); k=(m+2) if m>=0 else L; continue
            if s[k]=='{': d+=1
            elif s[k]=='}': d-=1
            k+=1
        res.append((i,k,prelude,j))
        i=k
    return res
dead_spans=[]; prune_spans=[]
def walk(s,off):
    global total
    for (a,b,pre,brace) in scan_block(s):
        if pre.startswith('@'):
            if re.match(r'@(media|layer|supports|container)',pre):
                walk(s[brace+1:b-1],off+brace+1)
            continue
        total+=1
        sels=[x.strip() for x in pre.split(',')]
        def sel_dead(sel):
            sel2=re.sub(r':(?:not|is|where|has)\([^()]*\)','',sel)
            classes=re.findall(r'\.([A-Za-z_][A-Za-z0-9_-]*)',sel2)
            ids=re.findall(r'#([A-Za-z_][A-Za-z0-9_-]*)',sel2)
            if not classes and not ids: return False
            return not (all(used(c) for c in classes) and all(used(x) for x in ids))
        flags=[sel_dead(x) for x in sels]
        if all(flags): dead_spans.append((off+a,off+b,pre))
        elif any(flags) and '(' not in pre:
            keep=[x for x,f in zip(sels,flags) if not f]
            ls=s.rfind('\n',0,a)+1; indent=s[ls:a] if s[ls:a].strip()=='' else ''
            prune_spans.append((off+a,off+brace,(',\n'+indent).join(keep)+' '))
walk(css,0)
lines=sum(css[a:b].count('\n')+1 for a,b,_ in dead_spans)
print(f'rules {total}, dead {len(dead_spans)}, ~{lines} lines; prunable selector lists {len(prune_spans)}')
if '-v' in sys.argv:
    for a,b,p in dead_spans[:400]: print('  ',p[:100])
if apply:
    s=css
    edits=[('del',a,b,None) for a,b,_ in dead_spans]+[('pre',a,b,t) for a,b,t in prune_spans]
    for kind,a,b,t in sorted(edits,key=lambda e:e[1],reverse=True):
        if kind=='pre':
            # keep the original indentation of the prelude
            s=s[:a]+t+s[b:]; continue
        e=b
        while e<len(s) and s[e] in ' \t': e+=1
        if e<len(s) and s[e]=='\n': e+=1
        s=s[:a]+s[e:]
    # drop empty @media/@layer blocks
    for _ in range(5):
        s=re.sub(r'@media[^{]*\{\s*\}\n?','',s)
        s=re.sub(r'@layer [a-z, ]+\{\s*\}\n?','',s)
        s=re.sub(r'@supports[^{]*\{\s*\}\n?','',s)
    s=re.sub(r'\n{3,}','\n\n',s)
    open(css_path,'w').write(s)
    print('applied; lines now', s.count('\n'))
if '--why' in sys.argv:
    c=sys.argv[sys.argv.index('--why')+1]
    print(c in tokens, [p for p in prefixes if c.startswith(p)])
