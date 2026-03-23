from ui.web import app

if __name__ == "__main__":
    print("Starting NDR Enterprise web dashboard...")
    app.run(debug=True, host='0.0.0.0', port=5000)

