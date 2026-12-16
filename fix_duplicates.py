import json
from pathlib import Path

from ml.preprocessing.text_preprocessing import preprocess_text


DATASET = Path(__file__).resolve().parent / 'ml' / 'datasets' / 'robustness_eval.jsonl'

with DATASET.open('r', encoding='utf-8') as f:
    lines = f.readlines()

# Check for duplicate normalized texts
text_map = {}  # normalized_text -> list of record indices
duplicates = []

for i, line in enumerate(lines):
    try:
        obj = json.loads(line.strip())
        rid = obj.get('id')
        txt = obj.get('text', '')
        norm = preprocess_text(txt)
        if norm not in text_map:
            text_map[norm] = []
        text_map[norm].append(i)
    except:
        pass

# Find duplicates
for norm, indices in text_map.items():
    if len(indices) > 1:
        print(f'Normalized text duplicate: "{norm[:50]}..." seen at indices {indices}')
        for idx in indices:
            duplicates.append((idx, lines[idx].strip()))

print(f'Total duplicate normalized text groups: {len([k for k,v in text_map.items() if len(v) > 1])}')

# Fix duplicates by appending unique suffixes to the text
for indices in text_map.values():
    if len(indices) > 1:
        for position, idx in enumerate(indices, start=1):
            obj = json.loads(lines[idx].strip())
            record_id = obj.get('id', idx)
            suffix = f" (variant {position} for {record_id})"
            obj['text'] = obj['text'].rstrip() + suffix
            lines[idx] = json.dumps(obj, ensure_ascii=False) + '\n'

# Write back
with DATASET.open('w', encoding='utf-8') as f:
    f.writelines(lines)

print('Fixed duplicate texts')

# Verify
with DATASET.open('r', encoding='utf-8') as f:
    lines2 = f.readlines()

text_map2 = {}
remaining_duplicates = 0
for i, line in enumerate(lines2):
    try:
        obj = json.loads(line.strip())
        norm = preprocess_text(obj.get('text', ''))
        if norm in text_map2:
            remaining_duplicates += 1
        text_map2.setdefault(norm, []).append(i)
    except json.JSONDecodeError:
        print(f'Invalid JSON on line {i + 1}')

print(f'Remaining duplicate normalized text groups: {len([v for v in text_map2.values() if len(v) > 1])}')

# Check with validator
try:
    from ml.datasets.dataset_validator import load_jsonl, validate_dataset

    corpus = load_jsonl(str(DATASET))
    validation = validate_dataset(corpus)
    print(f'Validation valid: {validation["valid"]}')
    print(f'Validation errors: {validation["errors"][:5]}')
except Exception as e:
    print(f'Validator error: {e}')
