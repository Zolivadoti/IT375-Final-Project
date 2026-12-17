"""Small, transparent AST-based SAST check. Not a substitute for Bandit."""
import ast
from pathlib import Path


def scan(path):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    findings = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            name = ast.unparse(n.func)
            if name in {'eval','exec','os.system','pickle.loads','pickle.load','hashlib.md5','hashlib.sha1'}:
                findings.append(('REVIEW',n.lineno,'Risky execution, deserialization or weak hash: '+name))
            if name.endswith(('.execute','.executemany','.executescript')) and n.args and not isinstance(n.args[0],ast.Constant):
                findings.append(('REVIEW',n.lineno,'Nonliteral SQL; inspect parameter binding'))
            if name == 'App' and n.args and '127.0.0.1' not in ast.unparse(n.args[0]):
                findings.append(('REVIEW',n.lineno,'Server binding needs review'))
            if name == 'print' and any(isinstance(x,ast.Name) and x.id in {'error','exc','e'} for x in n.args):
                findings.append(('REVIEW',n.lineno,'Raw exception may be printed'))
        if isinstance(n,ast.ImportFrom) and n.module == 'http.server':
            findings.append(('LIMIT',n.lineno,'Development HTTP server; localhost only'))
        if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='DEMO_ACCOUNTS' for x in n.targets):
            findings.append(('LIMIT',n.lineno,'Published fictional credentials; explicit demo setup only'))
        if isinstance(n,ast.ExceptHandler) and isinstance(n.type,ast.Name) and n.type.id=='Exception':
            findings.append(('REVIEW',n.lineno,'Broad exception boundary; confirm generic response and logging'))
    return sorted(findings,key=lambda x:x[1])


if __name__ == '__main__':
    results = scan(Path(__file__).with_name('app.py'))
    print('Northgate static source scan | app.py')
    for severity,line,message in results:
        print(f'{severity:6} L{line}: {message}')
    print(f'{len(results)} manual-review items; no automatic security certification.')
