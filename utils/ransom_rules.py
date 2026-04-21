import psutil

def check_processes():
    risky = []

    for p in psutil.process_iter(['name','cpu_percent']):
        try:
            if p.info['cpu_percent'] > 70:
                risky.append(p.info['name'])
        except:
            pass

    return risky