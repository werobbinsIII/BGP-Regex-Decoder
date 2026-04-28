#!/usr/bin/env python3
"""
Cisco BGP Regular Expression Decoder - Python Flask Version
Decode and understand Cisco IOS BGP regular expressions
"""

from flask import Flask, render_template_string, request, jsonify
import re

app = Flask(__name__)

# HTML template with embedded CSS and JavaScript
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cisco BGP Regular Expression Decoder</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }

        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }

        .header {
            background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }

        .header h1 {
            font-size: 28px;
            margin-bottom: 10px;
        }

        .header p {
            opacity: 0.9;
            font-size: 14px;
        }

        .content {
            padding: 30px;
        }

        .input-section {
            margin-bottom: 30px;
        }

        .input-group {
            margin-bottom: 20px;
        }

        label {
            display: block;
            font-weight: 600;
            margin-bottom: 8px;
            color: #333;
        }

        input[type="text"] {
            width: 100%;
            padding: 12px;
            border: 2px solid #e0e0e0;
            border-radius: 6px;
            font-size: 16px;
            font-family: 'Courier New', monospace;
            transition: border-color 0.3s;
        }

        input[type="text"]:focus {
            outline: none;
            border-color: #667eea;
        }

        .btn {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            padding: 12px 30px;
            border-radius: 6px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            transition: transform 0.2s, box-shadow 0.2s;
        }

        .btn:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(102, 126, 234, 0.4);
        }

        .btn:active {
            transform: translateY(0);
        }

        .examples {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 10px;
            margin-top: 15px;
        }

        .example-btn {
            background: #f5f5f5;
            border: 1px solid #ddd;
            padding: 10px;
            border-radius: 6px;
            cursor: pointer;
            font-family: 'Courier New', monospace;
            font-size: 13px;
            transition: all 0.2s;
        }

        .example-btn:hover {
            background: #667eea;
            color: white;
            border-color: #667eea;
        }

        .results {
            margin-top: 30px;
        }

        .result-card {
            background: #f8f9fa;
            border-left: 4px solid #667eea;
            padding: 20px;
            margin-bottom: 20px;
            border-radius: 6px;
        }

        .result-card h3 {
            color: #2a5298;
            margin-bottom: 15px;
            font-size: 18px;
        }

        .breakdown {
            background: white;
            padding: 15px;
            border-radius: 6px;
            margin-bottom: 15px;
        }

        .token {
            display: inline-block;
            margin: 5px;
            padding: 8px 12px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
            font-size: 14px;
        }

        .token-anchor {
            background: #ffe0b2;
            border: 1px solid #ff9800;
        }

        .token-literal {
            background: #c8e6c9;
            border: 1px solid #4caf50;
        }

        .token-wildcard {
            background: #bbdefb;
            border: 1px solid #2196f3;
        }

        .token-multiplier {
            background: #f8bbd0;
            border: 1px solid #e91e63;
        }

        .token-group {
            background: #e1bee7;
            border: 1px solid #9c27b0;
        }

        .token-escape {
            background: #fff9c4;
            border: 1px solid #fbc02d;
        }

        .explanation {
            background: white;
            padding: 15px;
            border-radius: 6px;
            line-height: 1.6;
        }

        .info-box {
            background: #e3f2fd;
            border: 1px solid #2196f3;
            border-radius: 6px;
            padding: 15px;
            margin-top: 20px;
        }

        .info-box h4 {
            color: #1976d2;
            margin-bottom: 10px;
        }

        .info-box ul {
            margin-left: 20px;
        }

        .info-box li {
            margin: 5px 0;
        }

        .error {
            background: #ffebee;
            border: 1px solid #f44336;
            border-radius: 6px;
            padding: 15px;
            color: #c62828;
            margin-top: 20px;
        }

        .legend {
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
            margin-top: 15px;
            padding: 15px;
            background: white;
            border-radius: 6px;
        }

        .legend-item {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 13px;
        }

        .legend-color {
            width: 20px;
            height: 20px;
            border-radius: 3px;
        }

        .test-input-section {
            background: white;
            padding: 15px;
            border-radius: 6px;
        }

        .test-input-wrapper {
            display: flex;
            gap: 10px;
            margin-bottom: 15px;
        }

        .test-input-wrapper input {
            flex: 1;
        }

        .btn-test {
            padding: 12px 20px;
            white-space: nowrap;
        }

        #custom-test-result {
            margin-top: 15px;
            padding: 15px;
            border-radius: 6px;
            font-family: 'Courier New', monospace;
            font-size: 16px;
            font-weight: 600;
            display: none;
        }

        #custom-test-result.show {
            display: block;
        }

        #custom-test-result.match-yes {
            background: #c8e6c9;
            border: 2px solid #4caf50;
            color: #2e7d32;
        }

        #custom-test-result.match-no {
            background: #ffcdd2;
            border: 2px solid #f44336;
            color: #c62828;
        }

        #custom-test-result .result-icon {
            font-size: 24px;
            margin-right: 10px;
        }

        #custom-test-result .result-text {
            display: flex;
            align-items: center;
        }

        @media (max-width: 768px) {
            .examples {
                grid-template-columns: 1fr;
            }
            
            .header h1 {
                font-size: 22px;
            }

            .test-input-wrapper {
                flex-direction: column;
            }

            .btn-test {
                width: 100%;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 Cisco BGP Regular Expression Decoder</h1>
            <p>Decode and understand Cisco IOS BGP regular expressions (Python Version)</p>
        </div>

        <div class="content">
            <div class="input-section">
                <div class="input-group">
                    <label for="regex-input">Enter BGP Regular Expression:</label>
                    <input type="text" id="regex-input" placeholder="e.g., ^100_" />
                </div>

                <button class="btn" onclick="decodeRegex()">Decode Expression</button>

                <div class="examples">
                    <button class="example-btn" onclick="loadExample('.*')">.*</button>
                    <button class="example-btn" onclick="loadExample('^$')">^$</button>
                    <button class="example-btn" onclick="loadExample('^100_')">^100_</button>
                    <button class="example-btn" onclick="loadExample('_100$')">_100$</button>
                    <button class="example-btn" onclick="loadExample('_100_')">_100_</button>
                    <button class="example-btn" onclick="loadExample('^[0-9]+$')">^[0-9]+$</button>
                </div>
            </div>

            <div class="info-box">
                <h4>📚 Quick Reference</h4>
                <ul>
                    <li><strong>^</strong> - Matches beginning of AS path</li>
                    <li><strong>$</strong> - Matches end of AS path</li>
                    <li><strong>_</strong> - Matches space, comma, start, end, or brace</li>
                    <li><strong>.</strong> - Matches any single character</li>
                    <li><strong>*</strong> - Matches zero or more of previous character</li>
                    <li><strong>+</strong> - Matches one or more of previous character</li>
                    <li><strong>[0-9]</strong> - Matches any digit</li>
                    <li><strong>(xyz)</strong> - Groups characters together</li>
                </ul>
            </div>

            <div id="results" class="results"></div>
        </div>
    </div>

    <script>
        function loadExample(regex) {
            document.getElementById('regex-input').value = regex;
            decodeRegex();
        }

        async function decodeRegex() {
            const regex = document.getElementById('regex-input').value.trim();
            const resultsDiv = document.getElementById('results');

            if (!regex) {
                resultsDiv.innerHTML = '<div class="error">Please enter a regular expression</div>';
                return;
            }

            try {
                const response = await fetch('/api/decode', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ regex: regex })
                });

                const data = await response.json();

                if (data.error) {
                    resultsDiv.innerHTML = `<div class="error">Error: ${data.error}</div>`;
                    return;
                }

                let html = `
                    <div class="result-card">
                        <h3>🔤 Token Breakdown</h3>
                        <div class="breakdown">
                            ${data.breakdown}
                        </div>
                        <div class="legend">
                            <div class="legend-item">
                                <div class="legend-color" style="background: #ffe0b2; border: 1px solid #ff9800;"></div>
                                <span>Anchor</span>
                            </div>
                            <div class="legend-item">
                                <div class="legend-color" style="background: #c8e6c9; border: 1px solid #4caf50;"></div>
                                <span>Literal</span>
                            </div>
                            <div class="legend-item">
                                <div class="legend-color" style="background: #bbdefb; border: 1px solid #2196f3;"></div>
                                <span>Wildcard</span>
                            </div>
                            <div class="legend-item">
                                <div class="legend-color" style="background: #f8bbd0; border: 1px solid #e91e63;"></div>
                                <span>Multiplier</span>
                            </div>
                            <div class="legend-item">
                                <div class="legend-color" style="background: #e1bee7; border: 1px solid #9c27b0;"></div>
                                <span>Group/Range</span>
                            </div>
                        </div>
                    </div>

                    <div class="result-card">
                        <h3>📖 Explanation</h3>
                        <div class="explanation">
                            ${data.explanation}
                        </div>
                    </div>

                    <div class="result-card">
                        <h3>🧪 Test Your Own AS Path</h3>
                        <div class="test-input-section">
                            <div class="test-input-wrapper">
                                <input type="text" id="custom-test-input" placeholder="Enter AS path (e.g., 100, 100 200, 100 200 300)" />
                                <button class="btn btn-test" onclick="testCustomPath()">Test Match</button>
                            </div>
                            <div id="custom-test-result"></div>
                        </div>
                    </div>
                `;

                resultsDiv.innerHTML = html;
                window.currentRegex = regex;
            } catch (error) {
                resultsDiv.innerHTML = `<div class="error">Error: ${error.message}</div>`;
            }
        }

        async function testCustomPath() {
            const input = document.getElementById('custom-test-input').value.trim();
            const resultDiv = document.getElementById('custom-test-result');
            
            if (!input) {
                resultDiv.className = 'match-no show';
                resultDiv.innerHTML = `
                    <div class="result-text">
                        <span class="result-icon">⚠️</span>
                        <span>Please enter an AS path to test</span>
                    </div>
                `;
                return;
            }

            const regex = window.currentRegex || '';
            
            try {
                const response = await fetch('/api/test', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ regex: regex, test_string: input })
                });

                const data = await response.json();
                
                resultDiv.className = data.matches ? 'match-yes show' : 'match-no show';
                
                if (data.matches) {
                    resultDiv.innerHTML = `
                        <div class="result-text">
                            <span class="result-icon">✅</span>
                            <div>
                                <div><strong>MATCH!</strong></div>
                                <div style="margin-top: 5px; font-size: 14px;">AS path "${input}" matches the pattern "${regex}"</div>
                            </div>
                        </div>
                    `;
                } else {
                    resultDiv.innerHTML = `
                        <div class="result-text">
                            <span class="result-icon">❌</span>
                            <div>
                                <div><strong>NO MATCH</strong></div>
                                <div style="margin-top: 5px; font-size: 14px;">AS path "${input}" does not match the pattern "${regex}"</div>
                            </div>
                        </div>
                    `;
                }
            } catch (error) {
                resultDiv.className = 'match-no show';
                resultDiv.innerHTML = `
                    <div class="result-text">
                        <span class="result-icon">❌</span>
                        <span>Error: ${error.message}</span>
                    </div>
                `;
            }
        }

        // Allow Enter key to test custom path
        document.addEventListener('DOMContentLoaded', function() {
            document.getElementById('regex-input').addEventListener('keypress', function(e) {
                if (e.key === 'Enter') {
                    decodeRegex();
                }
            });
        });

        // Load a default example on page load
        window.onload = function() {
            loadExample('^100_');
        };
    </script>
</body>
</html>
"""


class BGPRegexDecoder:
    """Decode and explain Cisco BGP regular expressions"""
    
    @staticmethod
    def analyze_tokens(regex):
        """Break down regex into visual tokens"""
        html = ''
        i = 0
        
        while i < len(regex):
            char = regex[i]
            
            if char == '^':
                html += '<span class="token token-anchor">^ (start)</span>'
                i += 1
            elif char == '$':
                html += '<span class="token token-anchor">$ (end)</span>'
                i += 1
            elif char == '_':
                html += '<span class="token token-anchor">_ (boundary)</span>'
                i += 1
            elif char == '.':
                html += '<span class="token token-wildcard">. (any char)</span>'
                i += 1
            elif char == '*':
                html += '<span class="token token-multiplier">* (0 or more)</span>'
                i += 1
            elif char == '+':
                html += '<span class="token token-multiplier">+ (1 or more)</span>'
                i += 1
            elif char == '?':
                html += '<span class="token token-multiplier">? (0 or 1)</span>'
                i += 1
            elif char == '\\':
                next_char = regex[i + 1] if i + 1 < len(regex) else ''
                html += f'<span class="token token-escape">\\{next_char} (literal)</span>'
                i += 2
            elif char == '[':
                j = i + 1
                while j < len(regex) and regex[j] != ']':
                    j += 1
                range_str = regex[i:j + 1]
                html += f'<span class="token token-group">{range_str} (range)</span>'
                i = j + 1
            elif char == '(':
                j = i + 1
                depth = 1
                while j < len(regex) and depth > 0:
                    if regex[j] == '(':
                        depth += 1
                    if regex[j] == ')':
                        depth -= 1
                    j += 1
                group = regex[i:j]
                html += f'<span class="token token-group">{group} (group)</span>'
                i = j
            elif char == '|':
                html += '<span class="token token-multiplier">| (or)</span>'
                i += 1
            else:
                literal = ''
                while i < len(regex) and regex[i].isalnum():
                    literal += regex[i]
                    i += 1
                if literal:
                    html += f'<span class="token token-literal">{literal}</span>'
                else:
                    html += f'<span class="token token-literal">{char}</span>'
                    i += 1
        
        return html
    
    @staticmethod
    def explain_regex(regex):
        """Generate human-readable explanation of regex"""
        
        # Special common patterns
        if regex == '.*':
            return '<p><strong>Matches anything (any character, zero or more times). This will match ALL AS paths.</strong></p>'
        
        if regex == '^$':
            return '<p><strong>Matches empty string (locally originated routes). Routes that originated in this router.</strong></p>'
        
        if regex == '^[0-9]+$':
            return '<p><strong>Matches directly connected autonomous system paths (only digits, at least one).</strong></p>'
        
        explanation = '<p><strong>'
        main_explanation = []
        
        # Check for AS loop detection: _([0-9]+)_.+\1_
        if re.search(r'_\(\[0-9\]\+\)_.+\\1_', regex):
            main_explanation.append('Detects <strong>AS path loops</strong> where the same AS number appears at least twice in different positions in the path')
            main_explanation.append('The pattern captures an AS number, then matches one or more intermediate AS numbers, then looks for the same AS number again')
            main_explanation.append('Example: "100 200 300 200" would match because AS 200 appears twice (loop detection)')
        
        # Check for private AS range (64512-65534)
        elif re.search(r'_\(6451\[2-9\]\|645\[2-9\]\[0-9\]\|64\[6-9\]\[0-9\]\{2\}\|65\[0-4\]\[0-9\]\{2\}\|655\[0-2\]\[0-9\]\|6553\[0-4\]\)_', regex):
            main_explanation.append('Matches AS paths containing any <strong>private AS number in the range 64512-65534</strong> anywhere in the path')
            main_explanation.append('This range represents 16-bit private AS numbers as defined in RFC 6996')
            main_explanation.append('The complex alternation pattern breaks down the range: 64512-64519, 64520-64599, 64600-64999, 65000-65499, 65500-65529, 65530-65534')
        
        # Check for optional group: ^ASN(_[0-9]+)?_(ASN1|ASN2)$
        elif match := re.search(r'^\^(\d+)\(_\[0-9\]\+\)\?_\((\d+(?:\|\d+)*)\)\$', regex):
            start_as = match.group(1)
            end_options = match.group(2).split('|')
            main_explanation.append(f'Matches AS paths that start with AS {start_as}, optionally followed by one intermediate AS number, and end with either AS {", ".join(end_options)}')
            main_explanation.append('The ? makes the middle AS number optional, so it matches both direct connections and paths with one intermediate AS')
            main_explanation.append(f'Example: "{start_as} {end_options[0]}" or "{start_as} 200 {end_options[1] if len(end_options) > 1 else end_options[0]}" would both match')
        
        # Check for pattern with multiple AS at start and specific end: ^ASN_([0-9]+_)+(ASN1|ASN2)$
        elif match := re.search(r'^\^(\d+)_\(\[0-9\]\+_\)\+\((\d+)\|(\d+)\)\$', regex):
            start_as = match.group(1)
            end_as1 = match.group(2)
            end_as2 = match.group(3)
            main_explanation.append(f'Matches AS paths that start with AS {start_as}, followed by one or more intermediate AS numbers, and end with either AS {end_as1} or AS {end_as2}')
            main_explanation.append(f'Example: "{start_as} 200 300 {end_as1}" would match (starts with {start_as}, has intermediate ASNs, ends with {end_as1})')
        
        # Check for exact count: ^([0-9]+_){3}[0-9]+$
        elif match := re.search(r'\^\(\[0-9\]\+_\)\{(\d+)\}\[0-9\]\+\$', regex):
            repeat_count = int(match.group(1))
            total_as = repeat_count + 1
            main_explanation.append(f'Matches AS paths with <strong>exactly {total_as} AS numbers</strong>')
            main_explanation.append(f'The pattern requires {repeat_count} AS number(s) followed by spaces, then one final AS number at the end')
            main_explanation.append('Example: "100 200 300 400" has 4 AS numbers separated by spaces')
        
        # Check for _ASN_ pattern
        elif match := re.search(r'^_(\d+)_$', regex):
            as_num = match.group(1)
            main_explanation.append(f'Matches AS paths that contain AS {as_num} <strong>anywhere</strong> in the path')
            main_explanation.append(f'The underscores ensure AS {as_num} is a complete AS number, not part of another number (e.g., matches "100 {as_num} 200" but not "{as_num}00")')
        
        # Check for prepending: _([0-9]+)_\1{n}$
        elif match := re.search(r'_\(\[0-9\]\+\)_\\1\{(\d+),?(\d*)\}\$?', regex):
            min_repeat = int(match.group(1))
            max_repeat = int(match.group(2)) if match.group(2) else min_repeat
            total_min = min_repeat + 1
            total_max = max_repeat + 1 if match.group(2) else total_min
            
            if total_min == total_max:
                main_explanation.append(f'Detects AS path prepending where the same AS number is repeated exactly {total_max} times at the end of the path')
            else:
                main_explanation.append(f'Detects AS path prepending where the same AS number is repeated {total_min} to {total_max} times at the end of the path')
            main_explanation.append('This is commonly used to detect or filter routes with AS path prepending (e.g., "100 200 200 200" where 200 appears multiple times)')
        
        # Check for ^ASN_
        elif match := re.search(r'^\^(\d+)_', regex):
            if '[0-9]' not in regex and '(' not in regex:
                as_num = match.group(1)
                main_explanation.append(f'Matches AS paths <strong>learned from</strong> (or passing through) autonomous system {as_num}')
                main_explanation.append(f'The path must start with AS {as_num}')
        
        # Check for _ASN$
        elif match := re.search(r'_(\d+)\$$', regex):
            if '(' not in regex and '|' not in regex:
                as_num = match.group(1)
                main_explanation.append(f'Matches AS paths <strong>originated in</strong> autonomous system {as_num}')
                main_explanation.append(f'The path must end with AS {as_num}')
        
        # Check for _ASN_ (not already caught)
        elif match := re.search(r'_(\d+)_', regex):
            if '[0-9]' not in regex and '(' not in regex:
                as_num = match.group(1)
                main_explanation.append(f'Matches AS paths containing autonomous system {as_num} <strong>anywhere</strong> in the path')
                main_explanation.append('The underscores ensure the AS number is a complete AS number with boundaries on both sides')
        
        # Generic fallback
        else:
            parts = []
            if regex.startswith('^'):
                parts.append('matches from the <strong>beginning</strong>')
            if regex.endswith('$'):
                parts.append('to the <strong>end</strong>')
            if '|' in regex:
                parts.append('with <strong>multiple alternatives</strong>')
            if '[0-9]+' in regex:
                parts.append('including <strong>one or more AS numbers</strong>')
            
            if parts:
                main_explanation = parts
            else:
                main_explanation.append('Complex pattern - see breakdown for details')
        
        explanation += ' '.join(main_explanation)
        explanation += '.</strong></p>'
        
        # Add pattern breakdown
        explanation += '<p style="margin-top: 10px; font-size: 14px; color: #666;">'
        explanation += '<strong>Pattern Breakdown:</strong><br>'
        
        details = []
        
        if '^' in regex:
            details.append('<strong>^</strong> = Must start at beginning of AS path')
        if '$' in regex:
            details.append('<strong>$</strong> = Must match to end of AS path')
        if '_' in regex:
            details.append('<strong>_</strong> = AS boundary (matches space, comma, start of path, end of path, or braces)')
        
        if '(' in regex and '|' not in regex:
            if ')+' in regex:
                details.append('<strong>( )+</strong> = Capture group with + quantifier - repeats the pattern one or more times')
            elif ')?' in regex:
                details.append('<strong>( )?</strong> = Optional capture group - the pattern may or may not be present (zero or one occurrence)')
            elif '){' in regex:
                details.append('<strong>( ){n}</strong> = Capture group with quantifier - repeats the pattern n times')
            else:
                details.append('<strong>( )</strong> = Capture group - saves the matched content for later reuse')
        
        if '\\1' in regex:
            details.append('<strong>\\1</strong> = Backreference to first captured group (must match the same AS number captured earlier)')
        
        if '.+\\1' in regex:
            details.append('<strong>.+</strong> = One or more of any character (intermediate AS numbers between the duplicate)')
        
        if ')?' in regex and ')+' not in regex:
            details.append('<strong>?</strong> = Optional (zero or one occurrence) - the preceding element may or may not be present')
        
        if match := re.search(r'\{(\d+),?(\d*)\}', regex):
            min_val = match.group(1)
            max_val = match.group(2)
            if max_val:
                details.append(f'<strong>{{{min_val},{max_val}}}</strong> = Must repeat between {min_val} and {max_val} times')
            else:
                details.append(f'<strong>{{{min_val}}}</strong> = Must repeat exactly {min_val} time(s)')
        
        if '[0-9]+' in regex:
            details.append('<strong>[0-9]+</strong> = One or more digits (matches any AS number)')
        
        if '|' in regex:
            pipe_count = regex.count('|')
            if pipe_count >= 5:
                details.append(f'<strong>|</strong> = Alternation (OR) - this pattern has {pipe_count + 1} alternatives to create a precise numeric range')
            else:
                details.append('<strong>|</strong> = Alternation (OR) - matches one of the alternatives')
        
        if details:
            explanation += '<br>'.join(details)
        
        explanation += '</p>'
        
        return explanation
    
    @staticmethod
    def test_match(regex, test_string):
        """Test if a string matches the regex pattern"""
        try:
            # Convert Cisco regex to Python regex
            python_regex = regex
            
            # Convert _ to boundary equivalent (start, end, space, comma, braces)
            python_regex = python_regex.replace('_', r'(^|$|\s|,|\{|\})')
            
            pattern = re.compile(python_regex)
            return bool(pattern.search(test_string))
        except Exception:
            return False


@app.route('/')
def index():
    """Serve the main page"""
    return render_template_string(HTML_TEMPLATE)


@app.route('/api/decode', methods=['POST'])
def decode():
    """API endpoint to decode a regex"""
    try:
        data = request.get_json()
        regex = data.get('regex', '')
        
        if not regex:
            return jsonify({'error': 'No regex provided'}), 400
        
        decoder = BGPRegexDecoder()
        breakdown = decoder.analyze_tokens(regex)
        explanation = decoder.explain_regex(regex)
        
        return jsonify({
            'breakdown': breakdown,
            'explanation': explanation
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/test', methods=['POST'])
def test():
    """API endpoint to test a regex against a string"""
    try:
        data = request.get_json()
        regex = data.get('regex', '')
        test_string = data.get('test_string', '')
        
        if not regex or not test_string:
            return jsonify({'error': 'Missing regex or test string'}), 400
        
        decoder = BGPRegexDecoder()
        matches = decoder.test_match(regex, test_string)
        
        return jsonify({
            'matches': matches,
            'regex': regex,
            'test_string': test_string
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    print("🚀 Starting Cisco BGP Regular Expression Decoder")
    print("📡 Server running at http://localhost:5000")
    print("Press Ctrl+C to stop")
    app.run(debug=True, host='0.0.0.0', port=5000)
