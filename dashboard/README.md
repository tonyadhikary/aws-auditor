# Dashboard

One React app, built in two ways:

| | Local dashboard | Public demo |
|---|---|---|
| Data | Your real findings | Made-up sample data |
| Approve button | Runs the real fix | Changes nothing |
| Build | `npm run build` | `npm run build:demo` |

## Use the local dashboard

Build it once, and again after changing it:

```powershell
npm install
npm run build
```

Then run `auditor dashboard`. It opens in your browser and works only on your computer. The address contains a
secret that is new each time, so do not share it.

## How real findings stay private

- The server listens only on `127.0.0.1` and refuses requests that lack the secret or come from other websites.
- The browser never receives AWS credentials. The Python server talks to AWS.
- The demo build leaves out the code that asks for real findings. `npm test` builds it and checks this.
