# Backup test services (Azure now, three more later)

**Why:** GitHub sometimes has no free Mac machine, so the Mac test waits and nothing can merge. Azure Pipelines
(by Microsoft) runs the same tests on its own Linux, Mac and Windows machines. Two bus routes to the same stop:
if one bus is late, the other still gets you there. Merges still wait until **every** platform passes.

**Cost:** free for public projects like OriGuard, as of Dec 2026. Microsoft gives public projects free parallel jobs
(machines that can run at the same time), but a new organisation has to ask for them once with a free form.
Microsoft's reply can take a few days, and some people report waiting longer. Check Microsoft's current terms before
relying on it. Never add a payment card: if a page asks for one, stop.

Dozen's choice (22 Dec): set up **Azure only for now**. The files for CircleCI, Codemagic and Bitrise are ready but
unused until he signs up later (after his Orikey project is done). An unused file does nothing: GitHub ignores it and
no check fails because of it.

The Azure test steps are in `azure-pipelines.yml` at the top of the repo. They copy the `test` job in
`.github/workflows/build.yml`. Keep the two in step when one changes.

## Now: Azure Pipelines (about 10 minutes, then a wait for Microsoft)

These need your own account, so only you can do them.

1. Go to dev.azure.com and choose **Start free with GitHub**. Sign in with your GitHub account (`ijioku`).
2. Make an organisation. Any name works, for example `ijioku`.
3. Make a project called `origuard` and set **Visibility** to **Public**. Public matters: private projects don't get the free Mac time.
4. Go to **Pipelines > New pipeline > GitHub**, pick `ijioku/origuard`, and allow the Azure Pipelines app on that repo only.
5. Choose **Existing Azure Pipelines YAML file**, pick `/azure-pipelines.yml` on `main`, then **Run**.
6. If the run says "No hosted parallelism has been purchased or granted", fill in Microsoft's free grant form
   (the error message links to it). Ask for the **public project** grant. Then wait for Microsoft's email.
7. Tell Claude when the first run finishes. Claude then makes Azure's result a required check next to GitHub's.

## What to expect

- Each pull request then shows two sets of checks: GitHub's (`build`) and Azure's (named after the Azure project).
- A merge happens only when Linux, Windows, Mac and security all pass on at least one service, and nothing is red.

## Later: the other three (only when Dozen wants them)

Each one reads its file from the repo and runs `scripts/ci_test.sh` (the same tests) on a Mac. Free plans change,
so check each one's current terms first, and never add a payment card.

| Service | File | Free plan (as of Dec 2026, check again) | Your steps |
|---|---|---|---|
| CircleCI | `.circleci/config.yml` | Free plan has monthly credits that include some Mac time | Sign up with GitHub, **Projects > Set up** `origuard`, choose "use the existing config" |
| Codemagic | `codemagic.yaml` | Personal plan: about 500 free Mac minutes a month | Sign up with GitHub, **Add application** `origuard`, pick "codemagic.yaml" |
| Bitrise | `bitrise.yml` | Small free Hobby plan | Sign up with GitHub, **Add new app** `origuard`, choose "use the bitrise.yml in the repo" |

Before Claude makes any of these a required check, it needs one green run on that service.
