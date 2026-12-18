# Enrichissement des données

## API CVE

import requests
cve_id = "CVE-2027-20601" #CVE TEST
url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
response = requests.get(url)
data = response.json()
# Extraire la description
description = data["containers"]["cna"]["descriptions"][0]["value"]
#%%
# Extraire le score CVSS
#ATTENTION tous les CVE ne contiennent pas nécessairement ce champ, gérez l’exception,
#ou peut etre au lieu de cvssV3_0 c’est cvssV3_1 ou autre clé
cvss_score = None
while cvss_score == None:
    try:
        for clé in data["containers"]["cna"]["metrics"][0]:
            if clé == "cvssV3_1":     #Cas cvssV3_1
                cvss_score =data["containers"]["cna"]["metrics"][0]["cvssV3_1"]["baseScore"]
            elif clé == "cvssV3_0" :  #Cas cvssV3_0
                cvss_score =data["containers"]["cna"]["metrics"][0]["cvssV3_0"]["baseScore"]
    except ValueError:   #En cas d'erreur donc pas de score
        print("Pas de score CVSS disponible")
        cvss_score = "N/A"
#%%
#Extraire le type cwe

cwe = "Non disponible"
cwe_desc="Non disponible"
problemtype = data["containers"]["cna"].get("problemTypes", {})
if problemtype and "descriptions" in problemtype[0]:
    cwe = problemtype[0]["descriptions"][0].get("cweId", "Non disponible")
    cwe_desc=problemtype[0]["descriptions"][0].get("description", "Non disponible")
# Extraire les produits affectés
affected = data["containers"]["cna"]["affected"]
for product in affected:
    vendor = product["vendor"]
    product_name = product["product"]
    versions = [v["version"] for v in product["versions"] if v["status"] == "affected"]
    print(f"Éditeur : {vendor}, Produit : {product_name}, Versions : {', '.join(versions)}")
# Afficher les résultats
print(f"CVE : {cve_id}")
print(f"Description : {description}")
print(f"Score CVSS : {cvss_score}")
print(f"Type CWE : {cwe}")
print(f"CWE Description : {cwe_desc}")

