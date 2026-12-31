"""支付 Provider 抽象；不依赖具体支付渠道或网络实现。"""
from typing import Protocol, runtime_checkable


@runtime_checkable
class PaymentProvider(Protocol):
    def create_payment(self, order, return_url, notify_url) -> dict:
        ...

    def query_payment(self, out_trade_no) -> dict:
        ...

    def refund(self, out_trade_no, out_request_no, amount_cents, reason) -> dict:
        ...

    def query_refund(self, out_trade_no, out_request_no) -> dict:
        ...

    def verify_notify(self, form) -> dict:
        ...
