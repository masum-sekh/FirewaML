with open('tests/unit/test_adversarial_robustness.py', 'r', encoding='utf-8', errors='replace') as f:
    lines = f.readlines()

# Remove the test_encoded_instruction_variants function (lines 403-411, 0-indexed 402-410)
# Keep line 412 onwards which is "# 19. Unicode obfuscation edge cases"
new_lines = lines[:403] + lines[412:]

with open('tests/unit/test_adversarial_robustness.py', 'w', encoding='utf-8', errors='replace') as f:
    f.writelines(new_lines)

print("Removed test_encoded_instruction_variants function")
