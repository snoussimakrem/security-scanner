#!/usr/bin/env python3
"""
Scanner Worker - Processes scan jobs from Redis queue
"""

import redis
import json
import time
import sys
import os
from scanners import SecurityScanOrchestrator

# Connect to Redis
redis_client = redis.Redis(
    host=os.getenv('REDIS_HOST', 'redis'),
    port=int(os.getenv('REDIS_PORT', 6379)),
    password=os.getenv('REDIS_PASSWORD', ''),
    decode_responses=True
)

def process_scan(job_data):
    """Process a single scan job"""
    try:
        print(f"[WORKER] Processing scan for: {job_data['url']}")
        
        # Initialize scanner
        scanner = SecurityScanOrchestrator()
        
        # Run scan
        results = scanner.scan(job_data['url'])
        
        # Add metadata
        results['scanId'] = job_data.get('id', 'unknown')
        results['timestamp'] = time.strftime('%Y-%m-%d %H:%M:%S')
        results['status'] = 'completed'
        
        print(f"[WORKER] Scan completed: {results['score']}/100")
        
        return results
        
    except Exception as e:
        print(f"[WORKER] Error processing scan: {e}")
        return {
            'error': str(e),
            'status': 'failed'
        }

def main():
    """Main worker loop"""
    print("[WORKER] Scanner worker started")
    print("[WORKER] Waiting for jobs...")
    
    while True:
        try:
            # Get job from queue (blocking)
            job_json = redis_client.brpop('scan_queue', timeout=30)
            
            if job_json:
                # Parse job data
                job_data = json.loads(job_json[1])
                print(f"[WORKER] Received job: {job_data['id']}")
                
                # Process the scan
                results = process_scan(job_data)
                
                # Store results in Redis
                redis_client.set(f"scan_result:{job_data['id']}", json.dumps(results))
                print(f"[WORKER] Results stored for: {job_data['id']}")
                
        except KeyboardInterrupt:
            print("[WORKER] Shutting down...")
            break
        except Exception as e:
            print(f"[WORKER] Error: {e}")
            time.sleep(5)

if __name__ == "__main__":
    main()