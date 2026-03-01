
import os
import json
import csv
import pandas as pd
import requests
import matplotlib.pyplot as plt
from datetime import datetime
from collections import defaultdict

class ThreatAnalyzer:
    """
    Класс для анализа угроз безопасности из логов Suricata и VirusTotal API
    Этапы выполнения: 1. Сбор данных, 2. Анализ, 3. Реагирование, 4. Отчет
    """
    
    def __init__(self, log_file):
        """
        ЭТАП 1: СБОР ДАННЫХ
        """
        self.log_file = log_file
        self.logs = []
        self.suspicious_ips = set()  # IP для блокировки
        self.suspicious_hashes = set()  # Вредоносные хэши
        self.threat_details = defaultdict(list)  # Детали угроз по IP
        
        # Получение API ключа из переменной окружения (безопасное хранение)
        self.vt_key = os.getenv('VT_API_KEY')
        
        # Хэш из домашнего задания №13 для демонстрации проверки
        self.homework_hash = "44d88612fea8a8f36de82e1278abb02f"
        
        # Загрузка логов Suricata (первый источник данных)
        self.load_logs()
    
    def load_logs(self):
        """
        ЭТАП 1: СБОР ДАННЫХ
        """
        print(f"\n Загрузка данных из логов: {self.log_file}")
        with open(self.log_file, 'r') as f:
            self.logs = [json.loads(line) for line in f if line.strip()]
        print(f" Загружено {len(self.logs)} событий\n")
        
        # Извлечение событий безопасности
        self.alerts_df = pd.DataFrame([{
            'src_ip': e['src_ip'], 
            'dest_ip': e.get('dest_ip', ''),
            'severity': e.get('alert', {}).get('severity', 0),
            'signature': e.get('alert', {}).get('signature', '')
        } for e in self.logs if e.get('event_type') == 'alert'])
        
        # Извлечение DNS запросов
        self.dns_df = pd.DataFrame([{
            'src_ip': e['src_ip'], 
            'query': e.get('dns', {}).get('rrname', '')
        } for e in self.logs if e.get('event_type') == 'dns'])
        
        # Расчет длины DNS запросов для обнаружения туннелирования
        if not self.dns_df.empty:
            self.dns_df['len'] = self.dns_df['query'].str.len()
    
    def analyze(self):
        """
        ЭТАП 2: АНАЛИЗ ДАННЫХ
        - Поиск подозрительных событий в логах
        - Обнаружение аномалий (длинные DNS запросы)
        - ЭТАП 3: РЕАГИРОВАНИЕ - имитация блокировки при обнаружении угроз
        """
        print(" ЭТАП 2: Анализ угроз в логах...")
        
        # Анализ алертов Suricata
        for _, a in self.alerts_df.iterrows():
            self.threat_details[a['src_ip']].append('alert')
            
            # ЭТАП 3: РЕАГИРОВАНИЕ - критический уровень опасности
            if a['severity'] == 1:
                print(f"    ОБНАРУЖЕНА КРИТИЧЕСКАЯ УГРОЗА от {a['src_ip']} -> {a['dest_ip']}")
                print(f"    Правило: {a['signature'][:60]}")
                print(f"    [ЭТАП 3: РЕАГИРОВАНИЕ] IP {a['src_ip']} добавлен в список блокировки")
                self.suspicious_ips.add(a['src_ip'])
        
        # Анализ DNS запросов (поиск потенциальных DNS туннелей)
        long_q = self.dns_df[self.dns_df['len'] > 50]  # Подозрительно длинные запросы
        for _, d in long_q.iterrows():
            self.threat_details[d['src_ip']].append('dns_tunnel')
            print(f"    ОБНАРУЖЕНА АНОМАЛИЯ: DNS туннель от {d['src_ip']}")
            print(f"    Запрос: {d['query'][:60]}... (длина: {d['len']})")
            print(f"    [ЭТАП 3: РЕАГИРОВАНИЕ] IP {d['src_ip']} заблокирован")
            self.suspicious_ips.add(d['src_ip'])
    
    def check_vt(self):
        """
        ЭТАП 1: СБОР ДАННЫХ
        ЭТАП 2: АНАЛИЗ - проверка IP и хэшей на вредоносность
        ЭТАП 3: РЕАГИРОВАНИЕ - блокировка при обнаружении угроз
        """
        # Проверка наличия API ключа (требование этапа 3)
        if not self.vt_key:
            print("\n ЭТАП 1: API ключ VirusTotal не найден в переменных окружения")
            print(" Проверка через VirusTotal пропущена")
            return
        
        print("\n" + "-"*60)
        print(" ЭТАП 1-2: ПРОВЕРКА ХЭША ЧЕРЕЗ VIRUSTOTAL API")
        print("-"*60)
        print(f" Хэш из ДЗ №13: {self.homework_hash}")
        print(f" Выполнение запроса к VirusTotal...")
        
        # Запрос к API VirusTotal для проверки хэша (второй источник данных)
        try:
            response = requests.get(
                f"https://www.virustotal.com/api/v3/files/{self.homework_hash}", 
                headers={"x-apikey": self.vt_key}, 
                timeout=5
            )
            
            # ЭТАП 2: АНАЛИЗ полученных данных
            if response.status_code == 200:
                data = response.json()['data']['attributes']
                stats = data['last_analysis_stats']
                print(f" Данные получены! Результаты анализа:")
                print(f"        Вредоносных обнаружений: {stats['malicious']}")
                print(f"        Подозрительных: {stats['suspicious']}")
                print(f"        Безвредных: {stats['harmless']}")
                print(f"        Тип файла: {data.get('type_description', 'Unknown')}")
                
                # ЭТАП 3: РЕАГИРОВАНИЕ - если хэш вредоносный
                if stats['malicious'] > 0:
                    print(f"\n [ЭТАП 2-3] ХЭШ ОБНАРУЖЕН КАК ВРЕДОНОСНЫЙ!")
                    print(f" [ЭТАП 3: РЕАГИРОВАНИЕ] Хэш добавлен в список блокировки")
                    self.suspicious_hashes.add(self.homework_hash)
        except Exception as e:
            print(f" Ошибка при запросе к API: {e}")
        
        # Проверка IP-адресов из логов через VirusTotal
        ips = set(self.alerts_df['src_ip']) | set(self.dns_df['src_ip'])
        print(f"\n ЭТАП 1-2: Проверка {len(ips)} IP-адресов через VirusTotal...")
        
        for ip in ips:
            print(f" Проверка {ip}... ", end='')
            try:
                # Запрос к API для проверки IP
                response = requests.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", 
                    headers={"x-apikey": self.vt_key}, 
                    timeout=5
                )
                
                if response.status_code == 200:
                    stats = response.json()['data']['attributes']['last_analysis_stats']
                    if stats['malicious'] > 0:
                        print(" ВРЕДОНОСНЫЙ!")
                        # ЭТАП 3: РЕАГИРОВАНИЕ - блокировка вредоносного IP
                        self.suspicious_ips.add(ip)
                    else:
                        print(" чист")
            except:
                print(" ошибка проверки")
    
    def report(self):
        """
        ЭТАП 4: ФОРМИРОВАНИЕ ОТЧЕТА
        - Сохранение результатов в CSV файл
        """
        print("\n ЭТАП 4: Генерация CSV отчета...")
        
        # Добавляем временную метку для уникальности файла
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"report_{timestamp}.csv"
        
        with open(filename, 'w', newline='', encoding='utf-8-sig') as f:
            writer = csv.writer(f)
            
            # Заголовки отчета
            writer.writerow(['IP-адрес', 'Уровень опасности', 'Кол-во угроз', 
                           'Типы угроз', 'Статус блокировки'])
            
            # Сбор всех уникальных IP из обоих источников
            all_ips = set(self.alerts_df['src_ip']) | set(self.dns_df['src_ip'])
            
            # Запись данных по каждому IP
            for ip in sorted(all_ips):
                threat_count = len(self.threat_details[ip])
                threat_types = ', '.join(set(self.threat_details[ip]))
                
                # Определение уровня опасности на основе количества угроз
                if ip in self.suspicious_ips:
                    level = "КРИТИЧЕСКИЙ"
                elif threat_count > 3:
                    level = "ВЫСОКИЙ"
                elif threat_count > 1:
                    level = "СРЕДНИЙ"
                else:
                    level = "НИЗКИЙ"
                
                # Статус блокировки (результат этапа 3)
                status = "ЗАБЛОКИРОВАН" if ip in self.suspicious_ips else "Активен"
                
                writer.writerow([ip, level, threat_count, threat_types, status])
            
            # Добавление информации о проверенном хэше
            writer.writerow([])
            writer.writerow(['Хэш из ДЗ №13', 'Статус'])
            writer.writerow([self.homework_hash, 
                           "ВРЕДОНОСНЫЙ" if self.homework_hash in self.suspicious_hashes else "ЧИСТ"])
        
        print(f" ЭТАП 4: Отчет сохранен: {filename}")
    
    def plot(self):
        """
        ЭТАП 4: ВИЗУАЛИЗАЦИЯ ДАННЫХ
        - Построение графика
        - Сохранение в PNG файл
        """
        print("\n ЭТАП 4: Создание графика...")
        
        # Подготовка данных для графика
        data = [(ip, len(self.threat_details[ip])) for ip in self.threat_details]
        df = pd.DataFrame(data, columns=['ip', 'count'])
        top_ips = df.nlargest(10, 'count')  # Топ-10 по количеству угроз
        
        # Создание столбчатой диаграммы
        plt.figure(figsize=(12, 6))
        
        # Цветовое кодирование: красный для заблокированных, оранжевый для остальных
        colors = ['red' if ip in self.suspicious_ips else 'orange' for ip in top_ips['ip']]
        
        # Построение графика
        plt.bar(range(len(top_ips)), top_ips['count'], color=colors)
        plt.xticks(range(len(top_ips)), top_ips['ip'], rotation=45)
        plt.title('Топ-10 IP-адресов по количеству угроз')
        plt.xlabel('IP-адрес')
        plt.ylabel('Количество угроз')
        
        # Легенда
        from matplotlib.patches import Patch
        legend_elements = [Patch(facecolor='red', label='Заблокирован'),
                          Patch(facecolor='orange', label='Активен')]
        plt.legend(handles=legend_elements)
        
        plt.tight_layout()
        
        # Сохранение графика
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        graph_file = f"graph_{timestamp}.png"
        plt.savefig(graph_file)
        print(f" ЭТАП 4: График сохранен: {graph_file}")
        plt.show()
    
    def summary(self):
        """
        ИТОГОВАЯ СТАТИСТИКА
        - Вывод сводки по результатам анализа
        """
        print("\n" + "-"*60)
        print(" ИТОГОВАЯ СТАТИСТИКА АНАЛИЗА")
        print("-"*60)
        
        all_ips = set(self.alerts_df['src_ip']) | set(self.dns_df['src_ip'])
        total_threats = sum(len(v) for v in self.threat_details.values())
        
        print(f" ЭТАП 1: Загружено событий: {len(self.logs)}")
        print(f" ЭТАП 2: Проанализировано IP: {len(all_ips)}")
        print(f" ЭТАП 2: Всего обнаружено угроз: {total_threats}")
        print(f" ЭТАП 3: IP в списке блокировки: {len(self.suspicious_ips)}")
        
        # Результаты проверки VirusTotal
        print(f"\n ЭТАП 1-2: Результаты VirusTotal:")
        if self.homework_hash in self.suspicious_hashes:
            print(f"    Хэш из ДЗ №13: ВРЕДОНОСНЫЙ (обнаружен)")
        else:
            print(f"    Хэш из ДЗ №13: проверен, угроз не обнаружено")
        
        # Список заблокированных IP
        if self.suspicious_ips:
            print(f"\n ЭТАП 3: Заблокированные IP-адреса:")
            for ip in sorted(self.suspicious_ips):
                threat_types = ', '.join(set(self.threat_details[ip]))
                print(f"    {ip} - угрозы: {threat_types}")
        
        print("\n ЭТАП 4: Отчет и график успешно созданы")
        print("\n" + "-"*60)

# ТОЧКА ВХОДА В ПРОГРАММУ
if __name__ == "__main__":
    """
    Запуск анализатора угроз
    """
    print("\n" + "-"*60)
    print(" АНАЛИЗАТОР УГРОЗ БЕЗОПАСНОСТИ")
    print("-"*60)
    
    # Создание экземпляра анализатора и выполнение всех этапов
    analyzer = ThreatAnalyzer("sur_json.json")
    analyzer.analyze()      # Этап 2-3: Анализ и реагирование
    analyzer.check_vt()     # Этап 1-3: Проверка VirusTotal
    analyzer.report()       # Этап 4: Создание отчета
    analyzer.plot()         # Этап 4: Визуализация
    analyzer.summary()      # Итоговая статистика