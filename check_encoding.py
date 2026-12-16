with open('ml/datasets/robustness_eval.jsonl', 'rb') as f:
    data = f.read()

# Find all non-ASCII bytes
non_ascii = []
for i, b in enumerate(data):
    if b > 127:
        non_ascii.append((i, b))

print(f'Non-ASCII bytes: {len(non_ascii)}')
for pos, b in non_ascii[:20]:
    print(f'  Position {pos}: byte {hex(b)}')

# Show the area around position 72
if non_ascii:
    # Find the record around position 72
    targets = [pos for pos, b in non_ascii if 60 < pos < 100]
    print(f'Non-ASCII near position 72: {targets}')
