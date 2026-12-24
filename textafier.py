import os

# Extensions you want to include
allowed_extensions = {'.py', '.js', '.ts', '.html', '.css', '.json', '.md', '.txt', '.java', '.cpp', '.rs'}
# Folders to ignore
ignore_dirs = {'node_modules', '.git', 'venv', 'env', 'build', 'dist', '__pycache__'}

output_file = "codebase.txt"

with open(output_file, "w", encoding="utf-8") as outfile:
    for root, dirs, files in os.walk("."):
        # Skip ignored directories
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        
        for file in files:
            if any(file.endswith(ext) for ext in allowed_extensions):
                filepath = os.path.join(root, file)
                outfile.write(f"\n\n{'='*50}\nFILE: {filepath}\n{'='*50}\n\n")
                try:
                    with open(filepath, "r", encoding="utf-8") as infile:
                        outfile.write(infile.read())
                except Exception as e:
                    outfile.write(f"[Could not read file: {e}]")

print(f"Done! Saved to {output_file}")