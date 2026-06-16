import hashlib
import ipaddress
import json
import math
import time


class BloomFilter:
    def __init__(self, size, num_hashes):
        self.size = size
        self.num_hashes = num_hashes
        self.bits = [0] * size

    def _get_hashes(self, value):
        hashes = []

        for i in range(self.num_hashes):
            text = str(i) + value
            hash_value = int(hashlib.md5(text.encode()).hexdigest(), 16)
            hashes.append(hash_value % self.size)

        return hashes

    def add(self, value):
        if not isinstance(value, str) or value == "":
            return

        for index in self._get_hashes(value):
            self.bits[index] = 1

    def contains(self, value):
        if not isinstance(value, str) or value == "":
            return False

        for index in self._get_hashes(value):
            if self.bits[index] == 0:
                return False

        return True


def check_password_uniqueness(bloom, passwords):
    result = {}

    for password in passwords:
        if not isinstance(password, str) or password == "":
            result[str(password)] = "некоректне значення"
        elif bloom.contains(password):
            result[password] = "вже використаний"
        else:
            result[password] = "унікальний"
            bloom.add(password)

    return result


class HyperLogLog:
    def __init__(self, p=10):
        self.p = p
        self.m = 2**p
        self.registers = [0] * self.m

    def add(self, value):
        hash_value = int(hashlib.sha1(value.encode()).hexdigest()[:16], 16)

        index = hash_value >> (64 - self.p)
        other_bits = hash_value & ((1 << (64 - self.p)) - 1)
        rank = self._count_zeroes(other_bits, 64 - self.p) + 1

        if rank > self.registers[index]:
            self.registers[index] = rank

    def _count_zeroes(self, number, bits_count):
        if number == 0:
            return bits_count

        return bits_count - number.bit_length()

    def count(self):
        alpha = 0.7213 / (1 + 1.079 / self.m)
        total = 0

        for register in self.registers:
            total += 2 ** (-register)

        estimate = alpha * self.m * self.m / total

        # Корекція для малих значень, бо в лог-файлі може бути не дуже багато IP
        empty_registers = self.registers.count(0)
        if estimate <= 2.5 * self.m and empty_registers > 0:
            estimate = self.m * math.log(self.m / empty_registers)

        return round(estimate)


def load_ips(filename):
    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            try:
                data = json.loads(line)
                ip = data.get("remote_addr")

                if ip is None:
                    continue

                ipaddress.ip_address(ip)
                yield ip
            except (json.JSONDecodeError, ValueError):
                continue


def exact_count(filename):
    unique_ips = set()

    for ip in load_ips(filename):
        unique_ips.add(ip)

    return len(unique_ips)


def hll_count(filename):
    hll = HyperLogLog()

    for ip in load_ips(filename):
        hll.add(ip)

    return hll.count()


def measure_time(func, filename):
    start = time.perf_counter()
    result = func(filename)
    finish = time.perf_counter()

    return result, finish - start


def print_table(exact_result, exact_time, hll_result, hll_time):
    print("Результати порівняння:")
    print(f"{'':<25}{'Точний підрахунок':>20}{'HyperLogLog':>15}")
    print(f"{'Унікальні елементи':<25}{float(exact_result):>20.1f}{float(hll_result):>15.1f}")
    print(f"{'Час виконання (сек.)':<25}{exact_time:>20.4f}{hll_time:>15.4f}")


if __name__ == "__main__":
    # Завдання 1
    bloom = BloomFilter(size=1000, num_hashes=3)

    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    for password, status in results.items():
        print(f"Пароль '{password}' - {status}.")

    # Завдання 2
    print()
    log_file = "lms-stage-access.log"

    exact_result, exact_time = measure_time(exact_count, log_file)
    hll_result, hll_time = measure_time(hll_count, log_file)

    print_table(exact_result, exact_time, hll_result, hll_time)
