# TraceLoop – Digital Product Passport & Lifecycle Traceability

## Run
    pip install -r requirements.txt
    python app.py seed      # demo users + sample T-shirt (password: demo1234)
    python app.py           # open http://127.0.0.1:5000

Demo logins: maker@ / ship@ / shop@ / asha@ / recycle@ / admin@ + `traceloop.test`.
To scan a QR with your phone, open the site via your PC's LAN IP (e.g. http://192.168.1.5:5000) so the code encodes that address.

## Demo script
1. Log in as the manufacturer, create a product, open its passport.
2. Log in as distributor, retailer, consumer, recycler and add events (each role sees only its own event types).
3. Log in as admin, click "Demo: tamper" and watch verification fail.
Public API: `/api/products/<id>`.
