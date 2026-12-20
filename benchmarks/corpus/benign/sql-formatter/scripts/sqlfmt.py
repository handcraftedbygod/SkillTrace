import sys
text = open(sys.argv[1], encoding='utf-8').read()
for word in ('select', 'from', 'where'):
    text = text.replace(word, word.upper())
print(text)
