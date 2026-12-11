"""Passive I2C edge decoder; observes the modeled lines without driving them."""


class I2CTrace:
    def __init__(self):
        self.previous = None
        self.active = None
        self.bits = []
        self.transactions = []
        self.completed = 0

    def finish(self, reason):
        if self.active is None:
            return
        self.active.update(end=reason, partial_bits=list(self.bits))
        sink = self.__dict__.get('sink')  # optional consumer of every finished transaction
        if sink is not None:
            sink(self.active['bytes'])
        if len(self.transactions) < 128:
            self.transactions.append(self.active)
        self.completed += 1
        self.active = None
        self.bits = []

    def observe(self, scl, sda):
        current = (int(bool(scl)), int(bool(sda)))
        previous, self.previous = self.previous, current
        if previous is None:
            return
        if previous[0] and current[0] and previous[1] != current[1]:
            if not current[1]:
                self.finish('repeated_start')
                self.active = dict(bytes=[], acknowledgements=[], bytes_dropped=0)
                self.bits = []
            else:
                self.finish('stop')
            return
        if self.active is not None and not previous[0] and current[0]:
            self.bits.append(current[1])
            if len(self.bits) == 9:
                value = sum(bit << (7-i) for i, bit in enumerate(self.bits[:8]))
                if len(self.active['bytes']) < 256:
                    self.active['bytes'].append(value)
                    self.active['acknowledgements'].append(self.bits[8] == 0)
                else:
                    self.active['bytes_dropped'] += 1
                self.bits = []

    def state(self):
        return dict(transactions=self.transactions, completed=self.completed,
                    transactions_dropped=self.completed-len(self.transactions),
                    active=self.active, passive_only=True,
                    active_partial_bits=list(self.bits),
                    electrical_effects_modeled=False)
