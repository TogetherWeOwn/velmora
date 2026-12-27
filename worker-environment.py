import os, re
count=sum(1 for name in os.environ if re.search("TOKEN|SECRET|AUTH|KEY|OIDC|GITHUB",name,re.I))
print(count)
raise SystemExit(int(count!=0))
