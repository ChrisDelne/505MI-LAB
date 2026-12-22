# EPSS Growth Prediction (FantaCVE)  

The aim of this lab is to predict which 10 CVEs will experience the highest increase in their EPSS scores before the end of the course, selecting them from the NVD publication dataset for the period 28/08/2026 - 27/09/2026.


## Background  

EPSS stands for Exploit Prediction Scoring System and is the state of the art for trying to predict how threatening is a CVE in the next month (probability estimation on future 30 days).  

$$
EPSS(\text{CVE}_i^d)=p(\text{CVE}_i\text{ exploited in }[d,d+30])
$$  

It is based on a continuously updated ML model (XGBoost Classifier) and is a crucial tool for vulnerability management and vulnerability prioritization inside an organization.  

However, EPSS is not a ground truth, in fact this Lab will eventually show how difficult is to define a good predictor of exploitation, highlighting that predicting real-world vulnerability exploitation remains an open and active challenge.  


## Working environment and tools

Environment:  
* Python 3.14.x  
* Jupyter notebook to document my discoveries    

Tools:  
* NVD REST API v2.0 and Empirical Security to gather information  
* [Streamlit app](https://fantacve.streamlit.app/) provided by the professor for progress monitoring  
* `pandas`, `numpy`, `requests`, `matplotlib` and `seaborn` for EDA  
* `preprocessing_utils` script provided by the professor to parse the JSON file obtained from NVD  


## Lab execution  

I submitted the CVEs in date __19/10/2026__, so all the reasoning about choosing the CVEs happened prior to that date. All the considerations made in the [final section](#final-considerations) are made instead after the __16/12/2026__ (final day of analysis), in order to compare the EPSS values at the end of the recording period with respect to the original ones.


### 1. Data gathering and preprocessing  

To select the top-10 CVEs the professor gathered the CVEs of the designated month using NVD's API and transferred them inside a `DataFrame` object:  

```Python
base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
date_start_NVD = '2026-08-28T00:00:00.000Z'
date_end_NVD   = '2026-09-28T00:00:00.000Z'
start_index = 0
results_per_page = 1000
total_results = 1 

all_cves = []

while start_index < total_results:
    params = {
        "pubStartDate": date_start_NVD,
        "pubEndDate": date_end_NVD,
        "resultsPerPage": results_per_page,
        "startIndex": start_index,
        "noRejected": ""
    }
    response = requests.get(base_url, params=params, timeout=6)
    if response.status_code == 429:
        print("Rate limit raggiunto. Aspetto 30 secondi...")
        time.sleep(30)
        continue

    if response.status_code != 200:
        print("Error:", response.status_code, response.reason, response.content)
        break

    data = response.json()
    total_results = data.get("totalResults", 0)
    all_cves.extend(data.get("vulnerabilities", []))
    start_index += results_per_page

    print(f"{start_index} / {total_results}")

    time.sleep(6)

# normalize and preprocess data
df = pd.json_normalize(all_cves, record_path=None, sep='.', max_level=None)
df = preprocess_NVD_data(df)

# remove vulnerabilities marked as "reject" or "reserved"
df = df[(df['cve.vulnStatus']!='Reserved') & (df['cve.vulnStatus']!='Reject')]

# save nvd data
with open(os.path.join(data_path, "nvd_cves.json"), "w", encoding="utf-8") as f:
    json.dump(all_cves, f, indent=2)
    
# save the final dataframe
df.to_csv(os.path.join(data_path, "vuln_2026_09.csv"))
df['cve.id'].to_csv(os.path.join(data_path, "vuln_2026_09_id.csv"), sep = ',')
```


### 2. EDA  

My first analysis has been trying to know how many CVEs had been already evaluated with CVSS:  

```Python
cvePerc_w_cvss = (df['cvss_baseScore'].notna().sum() / df.shape[0]) * 100
print(f"Percentuale di CVE che hanno ottenuto il CVSS: {cvePerc_w_cvss:.2f}%")
```

At the moment i submitted the CVEs the amount of them that had already been evaluated with the CVSS were 82.62%.  

Then I observed the distribution of the CVSS scores across the CVEs:  

```Python
plt.figure()
sns.histplot(df['cvss_baseScore'].dropna(), bins=20, kde=True)
plt.xlabel("CVSS values")
plt.ylabel("CVEs with that CVSS")
plt.show()
```

![CVSS distribution](images/CVSS_distrib.png)  

From the graph emerges that the majority of the CVEs have a high CVSS.  

> Since the purpose of the Lab is to demonstrate that there is no good-enough predictor of the exploitability (threat) of a vulnerability I chose to give more weight to the CVEs without a CVSS, those with higher probability of triggering the biggest increase in EPSS after the evaluation of their CVSS, just for the sake of trying to win the __FantaCVE__ intra-course competition. Thus all my future reasoning is based on the hypothesis that NVD will assign CVSS scores to these vulnerabilities before the end of the monitoring window. 

So I divided the 14470 CVEs in the ones with CVSS and the ones without:  

```Python
# DataFrame copy with only the CVEs with CVSS
df_cvss = df[df['cvss_baseScore'].notna()].copy()
# DF copy with only the CVEs without CVSS
df_no_cvss = df[df['cvss_baseScore'].isna()].copy()
```

I proceeded downloading the EPSS values of all CVEs and merging them with the sets of CVE just created.  
For this analysis I used _Empirical Security_'s resources because more prone to be downloaded and parsed with respect to _FIRST_'s.  

```Python
url_epss = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
file_path = "data/epss_current.csv.gz"

os.makedirs("data", exist_ok=True)

response = requests.get(url_epss)
with open(file_path, "wb") as f:
    f.write(response.content)

df_epss_global = pd.read_csv(file_path, skiprows=1)

df_cvss_epss = pd.merge(left=df_cvss, right=df_epss_global, left_on='cve.id', right_on='cve', how='left')
df_cvss_epss = df_cvss_epss.drop(columns=['cve'])
print(f"CVE w CVSS & EPSS: {df_cvss_epss['cve.id'].count()}\n")

df_no_cvss_epss = pd.merge(left=df_no_cvss, right=df_epss_global, left_on='cve.id', right_on='cve', how='left')
df_no_cvss_epss = df_no_cvss_epss.drop(columns=['cve'])
print(f"CVE w/o CVSS but w EPSS: {df_no_cvss_epss['cve.id'].count()}")
```

Obtaining:  

| Division    | CVEs  |
|-------------|-------|
|CVE w CVSS   | 11955 |
|CVE w/o CVSS | 2515  |

Just to make sure I checked if the created sets were disjointed:  

```Python
df_cvss_no_epss = df_cvss[~df_cvss['cve.id'].isin(df_epss_global['cve'])]
print(f"CVE w CVSS but w/o EPSS: {df_cvss_no_epss['cve.id'].count()}\n")

df_no_cvss_no_epss = df_no_cvss[~df_no_cvss['cve.id'].isin(df_epss_global['cve'])]
print(f"CVE w/o CVSS & EPSS: {df_no_cvss_no_epss['cve.id'].count()}\n")

print(f"Disjointed? {len(df) == sum([len(df_cvss_epss), len(df_no_cvss_epss), len(df_cvss_no_epss), len(df_no_cvss_no_epss)])}")
```

I then checked which vendors were actually involved in each CVE using an auxiliary function called `vendor_estractor()`:  

```Python
df_cvss_epss['vendors'] = df_cvss_epss['vulnerable_cpes'].apply(vendor_estractor)

# need to unify all lists in a single one to count all vendors
all_vendors_cvss_epss = []
for lista in df_cvss_epss['vendors']:
    all_vendors_cvss_epss.extend(lista)

top_10_vendors_cvss_epss = pd.Series(all_vendors_cvss_epss).value_counts().head(10)
print(f"Top 10 vendors CVE w CVSS & EPSS: \n{top_10_vendors_cvss_epss}")
```

Obtaining the top-10 vendors for the CVEs with CVSS and EPSS. Here for brevity I report only the top-4 (the actual vendors used in my full criterion):

| Vendor | CVEs |
|---------|------|
|Microsoft| 1003 |
|Google | 515 |
|Oracle | 309 |
|Apple | 245 |

For the other group instead, since I couldn't elaborate statistics based on CVSS, I got a leaderboard based on number of references available online till that day, obtaining the following (shortened for brevity):  

```Python
df_no_cvss_epss[['cve.id', 'num_references', 'cve.sourceIdentifier']].sort_values(by='num_references', ascending=False).head(10)
```

| CVE | Online references |
|-----|-------------------|
|CVE-2026-79752| 13 |
|CVE-2026-87910| 12 |
|CVE-2026-82049| 12 |
|CVE-2026-90360| 10 |

I then proceded creating some graphs to visualize the vendor distribution across CVEs with CVSS and the distribution of the number of online references of the CVEs without CVSS.  

> Some text is in Italian due to the impossibility of re-running the code without altering the original graphs since the moment of writing this report is coming after the actual submission.

```Python
fig, axes = plt.subplots(1,2, figsize=(16,5))

# CVE with CVSS and EPSS
vendor_counts_all = pd.Series(all_vendors_cvss_epss).value_counts()

sns.barplot(
    x=vendor_counts_all.head(15).values, 
    y=vendor_counts_all.head(15).index, 
    ax=axes[0]
)
axes[0].set_title("Distribuzione CVE per i Principali Vendor (CVSS + EPSS)")
axes[0].set_xlabel("Numero di CVE")
axes[0].set_ylabel("Vendor")

# CVE without CVSS but with EPSS
sns.histplot(
    data=df_no_cvss_epss, 
    x='num_references', 
    discrete=True,
    color='orange', 
    ax=axes[1]
)
axes[1].set_title("Distribuzione N° Riferimenti/Citazioni (NO CVSS + EPSS)")
axes[1].set_xlabel("Numero di Riferimenti (num_references)")
axes[1].set_ylabel("Numero di CVE")

plt.tight_layout()
plt.show()
```

![Vendors and references distributions of the disjoint sets](images/vendors_references_distrib.png)

As my last analysis I visualized the statistics about the CWE of the "CVE without CVSS" set:  

```Python
cwe_counts = df_no_cvss_epss['cwe_list'].explode().dropna().value_counts().head(10).reset_index()
cwe_counts.columns = ['CWE', 'N_CVE'] # column renaming
print(cwe_counts)

plt.figure(figsize=(12, 6))
sns.barplot(data=cwe_counts, x='CWE', y='N_CVE')

plt.title("Distribuzione N° CVE per CWE (NO CVSS + EPSS)")
plt.xlabel("Codice CWE")
plt.ylabel("Numero di CVE per quella CWE")
plt.xticks(rotation=45)
plt.tight_layout()

plt.show()
```

Here I report just the bests:  

| CWE | CVEs |
|-----|------|
|CWE-79| 96 |
|CWE-862| 72 |
|CWE-22| 49 |
|CWE-863| 44 |

![Distribution of CVEs per CWE](images/CWE_distrib.png)

At this point of the analysis, for the set "CVEs without CVSS", my reasoning turned towards the exploitation of more critical CWEs even if less widespread because more prone to trigger the wanted explosive-behavior of the EPSS. Furthermore, with even more explosive potential are the ones with multiple critical CWE (Exploit Chaining).


### 3. Final idea  

Out of 10:  
* 4/10: __law of large numbers__ on CVEs with CVSS.  
I try to identify the most exploited patterns (CVEtag - CVSSvalue - vendor - ... combination). These choices are based primarly on the vendor weight (in proportion among Microsoft, Google, Oracle and Apple), selecting the ones with most dormant power.  
I combined:  
    * high CVSS: >= 8.0  
    * low EPSS: <= 0,05
    * presence of specific tags: AV Network, PR None, UI None    
    * higher online references  
    * most recent "last modified" field  
    * most recent "first publication" field  
* 6/10: **CVE-trigger** on CVEs without CVSS.  
These choices instead, involve a selection based on critical CWEs (OS/Command Injection, Code Injection, Auth Bypass, SQLi, Path Traversal, Broken Access Control and Out-of-bounds Write):  
    * low EPSS: < 0,01  
    * higher "multiple critical CWEs"  
    * higher online references  
    * most recent "last modified" field  
    * most recent "first publication" field  

```Python
# Group 1: CVEs with CVSS and EPSS
target_vendors = ["microsoft", "google", "oracle", "apple"]

blue_chip_condition = (
    (df_cvss_epss['cvss_baseScore'] >= 8.0) &
    (df_cvss_epss['epss'] <= 0.05) &
    (df_cvss_epss['cvss_attackVector'] == "NETWORK") &
    (df_cvss_epss['cvss_privilegesRequired'] == "NONE") &
    (df_cvss_epss['cvss_userInteraction'] == "NONE") & 
    (df_cvss_epss['vendors'].apply(lambda x: any(vendor in x for vendor in target_vendors))) # any vendor within the list
)
candidates = df_cvss_epss[blue_chip_condition].copy()

# proportional vendor division
top_4_vendors_cvss_epss_CVE = sum(top_10_vendors_cvss_epss.head(4))
microsoft_CVEs = round(4 * top_10_vendors_cvss_epss['microsoft'] / top_4_vendors_cvss_epss_CVE)
google_CVEs = round(4 * top_10_vendors_cvss_epss['google'] / top_4_vendors_cvss_epss_CVE)
oracle_CVEs = round(4 * top_10_vendors_cvss_epss['oracle'] / top_4_vendors_cvss_epss_CVE)
apple_CVEs = round(4 * top_10_vendors_cvss_epss['apple'] / top_4_vendors_cvss_epss_CVE)
vendor_choices = pd.DataFrame({
    "vendors": target_vendors,
    "choices": [microsoft_CVEs, google_CVEs, oracle_CVEs, apple_CVEs]
})

selected_blue_chips = []
for idx, row in vendor_choices.iterrows():
    vendor = row['vendors']
    slots = row['choices']

    if slots > 0:
        sub = candidates[candidates['vendors'].apply(lambda x: vendor in x)]
        sub_sorted = sub[~sub['cve.id'].isin(selected_blue_chips)].sort_values(by=['num_references', 'cve.lastModified', 'cve.published'], ascending=False)
    
        selected_blue_chips.extend(sub_sorted['cve.id'].head(slots).tolist())       

print(f"Selected {len(selected_blue_chips)}/4 blue chips: {selected_blue_chips}")

# GROUP 2: CVEs without CVSS but with EPSS
def parse_cwe(val):
    if val is None:
        return []
    if isinstance(val, (float, np.floating)) and np.isnan(val):
        return []
    
    if isinstance(val, str):
        val_clean = val.strip()
        if val_clean in ('', '[]', 'nan', 'None'):
            return []
        try:
            res = ast.literal_eval(val_clean)
            return list(res) if isinstance(res, (list, tuple, set)) else []
        except:
            return []
            
    if isinstance(val, (list, tuple, set, np.ndarray)):
        return list(val)
        
    return []

df_no_cvss_epss['cwe_parsed'] = df_no_cvss_epss['cwe_list'].apply(parse_cwe)

critical_cwes = ['CWE-78', 'CWE-94', 'CWE-287', 'CWE-89', 'CWE-22', 'CWE-862', 'CWE-787']

# how many and which critical CWEs are present in each row
df_no_cvss_epss['crit_cwe_matches'] = df_no_cvss_epss['cwe_parsed'].apply(
    lambda x: [cwe for cwe in x if cwe in critical_cwes]
)
df_no_cvss_epss['num_crit_cwes'] = df_no_cvss_epss['crit_cwe_matches'].apply(len)

trigger_candidates = df_no_cvss_epss[
    (df_no_cvss_epss['epss'] < 0.01) & 
    (df_no_cvss_epss['num_crit_cwes'] > 0)
].copy()

triggers_candidates_sorted = trigger_candidates.sort_values(
    by=['num_crit_cwes', 'num_references', 'cve.lastModified', 'cve.published'],
    ascending=[False, False, False, False]
)

triggers_selected = triggers_candidates_sorted['cve.id'].head(6).tolist()
print(f"Selected {len(triggers_selected)}/6 triggers:")
for idx, cve in enumerate(triggers_selected, 1):
    info = triggers_candidates_sorted[triggers_candidates_sorted['cve.id'] == cve].iloc[0]
    print(f"{idx}. {cve} | CWE Critiche: {info['crit_cwe_matches']} | Ref: {info['num_references']}")
```

At the end I just checked if my choices were feasible:  

```Python
chosen_CVEs = selected_blue_chips + triggers_selected
print("Feasible choiche" if set(chosen_CVEs).issubset((df['cve.id'])) else "Infeasible choice")
```


### 4. Submission  

I then proceeded submitting my choices with the code provided by the professor:  

```Python
nickname = 'Celta_Bug-o'

selected = ['CVE-2026-78501',
            'CVE-2026-83711',
            'CVE-2026-87544',
            'CVE-2026-83464',
            'CVE-2026-54237',
            'CVE-2026-82077',
            'CVE-2026-79752',
            'CVE-2026-87910',
            'CVE-2026-53966',
            'CVE-2026-69197',
           ]            

df[df['cve.id'].isin(selected)].to_csv(os.path.join(data_path, f'{nickname}.csv'))
```


### 5. Progress tracking

To complete the Lab I needed to track the progress of the EPSS value of the selected CVEs during the course.  

In order to do that I used the [Streamlit app](https://fantacve.streamlit.app/) provided by the professor.  


## Final considerations  

The final graph obtained from my CVEs' evolution is the following:  

![Streamlit CVE evolution](images/CVEs_evolution.png)  

With these beeing their final summarized statistics:  

![CVEs' statistics summary](images/CVEs_statistics.png)  

### Blue Chips considerations

The _Blue Chips portfolio_ (4/10) experienced a very small net increase. Only CVE-2026-83711 showed a significant increase in its EPSS score, while CVE-2026-83464 and CVE-2026-87544 decreased. CVE-2026-78501 returned to its initial value after some fluctuations during the monitoring period.

Overall, __the selection based on CVSS scores and technical characteristics did not clearly predict which vulnerabilities would increase their EPSS__, CVSS scores and favorable exploitation conditions were not sufficient to anticipate future changes in exploitation likelihood.

### Triggers considerations

The _Triggers portfolio_ (6/10) showed a slightly better overall result, with 4/6 CVEs increasing their EPSS scores. CVE-2026-54237 had the largest absolute and relative increase among all, with some smaller increases from CVE-2026-82077, CVE-2026-87910, and CVE-2026-79752.

However, CVE-2026-53966 and CVE-2026-69197 recorded significant decreases, partially penalizing the positive variations.

__The selection based on critical CWEs and the absence of CVSS information did not consistently predict EPSS growth either__. The presence of critical CWEs and additional references do not directly indicate future exploitation activity.

### Overall considerations

Considering all my choices, the portfolio experienced a small net increase, but the outcome was mixed. The sum of EPSS scores increased by approximately 2.04% between the initial and final observations.

The results show that both selection strategies had limitations in predicting future EPSS variations. Furthermore, EPSS movement cannot establish that a particular exploitation event occurred. The available data demonstrate a small increase in the portfolio's estimated exploitation likelihood, not successful prediction of real-world exploitation.