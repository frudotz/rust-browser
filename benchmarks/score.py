from pathlib import Path
for line in Path('docs/research/05-architecture-options.md').read_text().splitlines():
    row=line.split('|')
    if len(row)==11 and row[2].isdigit():
        s=list(map(int,row[2:8]))
        values=[sum(a*b for a,b in zip(s,w))/100 for w in ([20,20,15,20,15,10],[30,20,15,10,15,10])]
        print(row[1][0],values,float(row[8])==values[0])
