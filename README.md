# Cisco BGP Regular Expression Decoder (Python Version)

A Python Flask web application that decodes and explains Cisco IOS BGP regular expressions with visual breakdown and pattern testing.

## Features

- **Token Breakdown** - Visual color-coded analysis of each regex component
- **Plain English Explanation** - Describes what the pattern matches
- **Pattern Testing** - Test custom AS paths against your regex
- **Common Patterns** - Pre-loaded examples for quick reference
- **REST API** - JSON API endpoints for programmatic access

## Installation

### Requirements
- Python 3.8 or higher
- pip (Python package manager)

### Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Run the application:
```bash
python bgp_regex_decoder.py
```

3. Open your browser to:
```
http://localhost:5000
```

## Usage

### Web Interface

1. Enter a Cisco BGP regular expression in the input field
2. Click "Decode Expression" or press Enter
3. View the token breakdown and explanation
4. Test custom AS paths in the test section

### API Endpoints

#### Decode a regex
```bash
curl -X POST http://localhost:5000/api/decode \
  -H "Content-Type: application/json" \
  -d '{"regex": "^100_"}'
```

Response:
```json
{
  "breakdown": "<span class='token token-anchor'>^ (start)</span>...",
  "explanation": "<p><strong>Matches AS paths learned from...</strong></p>"
}
```

#### Test a regex
```bash
curl -X POST http://localhost:5000/api/test \
  -H "Content-Type: application/json" \
  -d '{"regex": "^100_", "test_string": "100 200"}'
```

Response:
```json
{
  "matches": true,
  "regex": "^100_",
  "test_string": "100 200"
}
```

## Example Patterns

- `.*` - Matches anything
- `^$` - Locally originated routes
- `^100_` - Learned from AS 100
- `_100$` - Originated in AS 100
- `_100_` - Any instance of AS 100
- `^[0-9]+$` - Directly connected AS paths
- `_([0-9]+)_\1{1,3}$` - AS path prepending detection
- `_([0-9]+)_.+\1_` - AS loop detection

## Supported Patterns

The decoder recognizes and explains:

- **Anchors**: `^` (start), `$` (end), `_` (boundary)
- **Wildcards**: `.` (any character), `.*`, `.+`
- **Multipliers**: `*`, `+`, `?`, `{n}`, `{n,m}`
- **Character classes**: `[0-9]`, `[a-z]`, `[0-9]+`
- **Groups**: `(pattern)`, capture groups
- **Alternation**: `(option1|option2|option3)`
- **Backreferences**: `\1`, `\2` for matching repeated AS numbers
- **Complex patterns**: Private AS ranges, AS prepending, loop detection

## File Structure

```
bgp_regex_decoder.py    # Main Flask application
requirements.txt        # Python dependencies
README.md              # This file
```

## Technical Details

- **Backend**: Python 3 with Flask web framework
- **Frontend**: Vanilla JavaScript (no frameworks)
- **Styling**: CSS3 with responsive design
- **Pattern Matching**: Python regex engine with Cisco-specific conversions

## Production Deployment

For production use, consider:

1. Using a production WSGI server (gunicorn, uWSGI):
```bash
pip install gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 bgp_regex_decoder:app
```

2. Setting up a reverse proxy (nginx, Apache)

3. Disabling debug mode:
```python
app.run(debug=False, host='0.0.0.0', port=5000)
```

## License

Free to use for network engineering and educational purposes.

## Author

Created for network engineers working with Cisco BGP configurations.
