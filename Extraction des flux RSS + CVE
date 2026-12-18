#%%%BANQUES A IMPORTER

import feedparser

import requests
import re # extraire les données importantes dans un long texte
import pandas as pd
#%%%

# FONCTION EXTRACTION RSS

def recupDonnees(url, type_bulletin) :
    rss = feedparser.parse(url)
    bulletins = []   #liste de dico contenant les infos RSS
 
    for entry in rss.entries:  #parcourir les bulletins

        bulletin = {}

        bulletin["Titre"] = entry.title
        bulletin["Description"] = entry.description
        bulletin["Lien"] = entry.link
        bulletin["Date"] = entry.published
        bulletin["Type"] = type_bulletin
        bulletin["ID ANSSI"] = entry.link.rstrip("/").split("/")[-1] #dernier élémnent de la liste 
        
        bulletins.append(bulletin)
        
    return bulletins

url_feed = "https://www.cert.ssi.gouv.fr/avis/feed/"
url_alert = "https://cert.cyber.gouv.fr/alerte/feed/"

avis = recupDonnees(url_feed, "Avis")
alertes = recupDonnees(url_alert, "Alerte")

bulletins = avis + alertes
print("Nombre d'avis :", len(avis),'|',"Nombre d'alertes :", len(alertes),'|',"Nombre total de bulletins :", len(bulletins))


#%%%

#JSON D'UN BULLETIN
def recupJSON(lien):
    url = lien.rstrip("/") + "/json/"
    try:
        response = requests.get(url)
        if response.status_code == 200:   #si requête acceptée et traitée avec succès 

            data = response.json()
            return data

        else:
            print("Erreur HTTP :", response.status_code)

    except ValueError as e:
        print("Erreur :", e)

    return None


# Test de la fonction
data = recupJSON(bulletins[0]["Lien"])

if data is not None:
    print(type(data))
    print(data.keys())


#%%EXTRACTION DES CVE D'UN BULLETIN

def extractionCVE(data):

    ref_cves = []

    # Extraction depuis la clé "cves"
    for cve in data.get("cves", []):

        ref_cves.append(cve["name"])

    # Extraction avec une expression régulière
    cve_pattern = r"CVE-\d{4}-\d{4,7}"

    cve_list = re.findall(cve_pattern, str(data))

    # Regroupement et suppression des doublons
    cves = sorted(set(ref_cves + cve_list))

    return cves


# Test de la fonction
if data is not None:
    cves = extractionCVE(data)

    print("CVE trouvées :", cves)
    print("Nombre de CVE :", len(cves))


#%%ASSOCIATION DES BULLETINS ET DES CVE

def associationCVE(bulletins):

    resultats = []

    for bulletin in bulletins:

        data = recupJSON(bulletin["Lien"])

        if data is not None:

            cves = extractionCVE(data)
            for cve in cves:
                donnee = bulletin.copy()
                donnee["CVE"] = cve
                resultats.append(donnee)
    return resultats


# Test sur les 5 premiers bulletins
resultats = associationCVE(bulletins[:6])

print("Nombre d'associations :", len(resultats))


#%%CREATION DU DATAFRAME INTERMEDIAIRE

df = pd.DataFrame(resultats)

if not df.empty:

    # Suppression des associations en doublon
    df = df.drop_duplicates(subset=["ID ANSSI", "CVE"])

    print(df.head())
    print(df.shape)
else:
    print("Aucune CVE récupérée")
    
