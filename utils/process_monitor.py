import psutil

def check_processes():

    suspicious = []

    keywords = [
        "encrypt",
        "crypto",
        "ransom",
        "miner",
        "hack",
        "malware"
    ]

    for proc in psutil.process_iter(['pid', 'name']):

        try:
            name = proc.info['name'].lower()

            for k in keywords:
                if k in name:
                    suspicious.append({
                        "pid": proc.pid,
                        "name": proc.info['name']
                    })

        except:
            pass

    return {
        "total": len(list(psutil.process_iter())),
        "suspicious": suspicious
    }