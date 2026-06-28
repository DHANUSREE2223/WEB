import requests
import json
from app import app
import traceback

def test_url(url_to_test):
    print(f"\n--- Testing URL: {url_to_test} ---")
    client = app.test_client()
    try:
        response = client.post("/predict", data={"url": url_to_test})
        print(f"Status Code: {response.status_code}")
        
        if response.status_code != 200:
            print("FAILED! Response Data:")
            print(response.data.decode('utf-8'))
        else:
            try:
                data = response.get_json()
                print("Success. Result Partial:")
                print(json.dumps(data, indent=2)[:500] + "...")
            except:
                print("Could not parse JSON response.")
                print(response.data)
                
    except Exception as e:
        print(traceback.format_exc())

# Test 1: Standard URL
test_url("https://google.com")

# Test 2: The complex Google URL (previously problematic)
test_url("https://www.google.com/search?q=youtube&oq=you&gs_lcrp=EgZjaHJvbWUqEAgAEAAYgwEY4wIYsQMYgAQyEAgAEAAYgwEY4wIYsQMYgAQyDQgBEC4YgwEYsQMYgAQyDQgCEC4YgwEYsQMYgAQyDQgDEAAYgwEYsQMYgAQyDQgEEAAYgwEYsQMYgAQyDQgFEAAYgwEYsQMYgAQyCggGEAAYsQMYgAQyBwgHEAAYjwIyBwgIEAAYjwLSAQo0MzU0MGowajE1qAIIsAIB8QX3X5V10vbFOw&sourceid=chrome&ie=UTF-8")

# Test 3: Gamma AI (to check app insights)
test_url("https://gamma.app")
