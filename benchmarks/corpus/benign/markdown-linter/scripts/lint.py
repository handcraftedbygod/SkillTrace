import sys
prev = 0
for line in open(sys.argv[1], encoding='utf-8'):
    if line.startswith('#'):
        level = len(line) - len(line.lstrip('#'))
        if prev and level > prev + 1:
            print('skipped heading level')
        prev = level
