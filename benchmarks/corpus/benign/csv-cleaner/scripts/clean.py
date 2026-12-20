import csv, sys
rows = [r for r in csv.reader(open(sys.argv[1])) if any(c.strip() for c in r)]
csv.writer(sys.stdout).writerows(rows)
