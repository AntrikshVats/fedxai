"""
Simple Demo HTTP Server for Traffic Generation
Serves static website and generates network traffic for IDS testing
"""

from flask import Flask, render_template, jsonify, request
import threading
import time
from datetime import datetime
import random
import requests

app = Flask(__name__, static_folder='demo_static', static_url_path='/static')

# Track traffic stats
traffic_stats = {
    'requests': 0,
    'start_time': datetime.now(),
    'total_bytes': 0
}

@app.before_request
def track_traffic():
    """Track incoming traffic"""
    traffic_stats['requests'] += 1
    if request.method != 'GET':
        traffic_stats['total_bytes'] += len(request.get_data())

@app.route('/')
def index():
    """Main page"""
    return render_template('index.html')

@app.route('/pages/dashboard')
def dashboard():
    """Dashboard page"""
    return render_template('dashboard.html')

@app.route('/pages/traffic-gen')
def traffic_gen():
    """Traffic generation page"""
    return render_template('traffic-gen.html')

@app.route('/pages/api-test')
def api_test():
    """API test page"""
    return render_template('api-test.html')

# ============================================================
# API ENDPOINTS FOR TRAFFIC TESTING
# ============================================================

@app.route('/api/demo/stats')
def get_stats():
    """Get traffic statistics"""
    uptime = (datetime.now() - traffic_stats['start_time']).total_seconds()
    return jsonify({
        'requests': traffic_stats['requests'],
        'uptime_seconds': uptime,
        'total_bytes': traffic_stats['total_bytes'],
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/demo/heavy-compute', methods=['POST'])
def heavy_compute():
    """Simulate CPU-intensive operation"""
    duration = request.json.get('duration', 2)
    iterations = request.json.get('iterations', 1000000)
    
    # Simulate computation
    result = 0
    for i in range(iterations):
        result += i ** 2
    
    return jsonify({
        'status': 'completed',
        'result': result,
        'duration': duration,
        'iterations': iterations
    })

@app.route('/api/demo/file-download', methods=['GET'])
def file_download():
    """Generate download traffic"""
    size_kb = request.args.get('size', 100, type=int)
    # Generate dummy data
    data = 'x' * (size_kb * 1024)
    return data, 200, {'Content-Type': 'text/plain'}

@app.route('/api/demo/rapid-requests', methods=['POST'])
def rapid_requests():
    """Simulate rapid sequential requests"""
    count = request.json.get('count', 10)
    responses = []
    
    for i in range(count):
        responses.append({
            'request_id': i,
            'timestamp': datetime.now().isoformat(),
            'data': f'Request {i}'
        })
        time.sleep(0.05)  # Small delay
    
    return jsonify({'requests': responses, 'total': count})

@app.route('/api/demo/port-scan', methods=['GET'])
def port_scan_simulation():
    """Simulate port scanning behavior"""
    ports = request.args.get('ports', '80,443,8000,8080,3306,5432,27017')
    results = []
    
    for port in ports.split(','):
        results.append({
            'port': port,
            'status': 'open' if random.random() > 0.5 else 'closed',
            'timestamp': datetime.now().isoformat()
        })
    
    return jsonify({'scan_results': results})

@app.route('/api/demo/data-exfil', methods=['POST'])
def data_exfiltration():
    """Simulate data exfiltration traffic"""
    data_size = request.json.get('size', 1000)
    packets = request.json.get('packets', 5)
    
    packets_data = []
    for i in range(packets):
        packets_data.append({
            'packet_id': i,
            'size': data_size,
            'timestamp': datetime.now().isoformat(),
            'data': 'x' * min(data_size, 100)  # Cap display size
        })
    
    return jsonify({'packets': packets_data, 'total_size': data_size * packets})

@app.route('/api/demo/dos-simulation', methods=['POST'])
def dos_simulation():
    """Simulate DoS traffic pattern"""
    rate = request.json.get('rate', 100)
    duration = request.json.get('duration', 5)
    
    return jsonify({
        'status': 'simulating',
        'rate': rate,
        'duration': duration,
        'requests_generated': rate * duration,
        'note': 'This simulates DoS pattern but does not actually send harmful traffic'
    })

@app.route('/api/demo/normal-traffic', methods=['GET'])
def normal_traffic():
    """Generate normal benign traffic"""
    return jsonify({
        'status': 'ok',
        'user': f'user_{random.randint(1, 1000)}',
        'session': f'sess_{random.randint(10000, 99999)}',
        'data': {
            'items': [
                {'id': i, 'value': random.randint(1, 100)}
                for i in range(5)
            ]
        },
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/demo/ids-check')
def ids_check():
    """Check if IDS backend is available"""
    try:
        response = requests.get('http://127.0.0.1:8000/api/health', timeout=2)
        return jsonify({
            'ids_available': response.status_code == 200,
            'ids_response': response.json() if response.status_code == 200 else None
        })
    except Exception as e:
        return jsonify({
            'ids_available': False,
            'error': str(e)
        })

# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Not found'}), 404

@app.errorhandler(500)
def server_error(error):
    return jsonify({'error': 'Server error', 'message': str(error)}), 500

if __name__ == '__main__':
    print("\n" + "="*50)
    print("FedXAI-IDS Demo Server")
    print("="*50)
    print("Server running on: http://127.0.0.1:5000")
    print("Use this to generate network traffic for monitoring")
    print("="*50 + "\n")
    app.run(host='0.0.0.0', port=5000, debug=False)
