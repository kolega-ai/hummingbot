import asyncio
import concurrent.futures
import threading
import time
from decimal import Decimal
from test.isolated_asyncio_wrapper_test_case import IsolatedAsyncioWrapperTestCase
from typing import Awaitable
from unittest.mock import patch

from hummingbot.connector.derivative.dydx_v4_perpetual import dydx_v4_perpetual_constants as CONSTANTS
from hummingbot.connector.derivative.dydx_v4_perpetual.data_sources.dydx_v4_data_source import (
    AtomicSequenceGenerator, 
    DydxPerpetualV4Client
)
from hummingbot.connector.derivative.dydx_v4_perpetual.dydx_v4_perpetual_derivative import DydxV4PerpetualDerivative


class DydxPerpetualV4ClientTests(IsolatedAsyncioWrapperTestCase):
    # the level is required to receive logs from the data source logger
    level = 0

    @patch("hummingbot.core.utils.trading_pair_fetcher.TradingPairFetcher.fetch_all")
    def setUp(self, _) -> None:
        super().setUp()
        self.async_tasks = []

        self.secret_phrase = "mirror actor skill push coach wait confirm orchard " \
                             "lunch mobile athlete gossip awake miracle matter " \
                             "bus reopen team ladder lazy list timber render wait"
        self._dydx_v4_chain_address = "dydx14zzueazeh0hj67cghhf9jypslcf9sh2n5k6art"
        self.base_asset = "TRX"
        self.quote_asset = "USD"  # linear
        self.trading_pair = "TRX-USD"

        self.exchange = DydxV4PerpetualDerivative(
            dydx_v4_perpetual_secret_phrase=self.secret_phrase,
            dydx_v4_perpetual_chain_address=self._dydx_v4_chain_address,
            trading_pairs=[self.trading_pair],
        )
        self.exchange._margin_fractions[self.trading_pair] = {
            "initial": Decimal(0.1),
            "maintenance": Decimal(0.05),
            "clob_pair_id": "15",
            "atomicResolution": -4,
            "stepBaseQuantums": 1000000,
            "quantumConversionExponent": -9,
            "subticksPerTick": 1000000,
        }
        self.v4_client = DydxPerpetualV4Client(
            self.secret_phrase,
            self._dydx_v4_chain_address,
            self.exchange
        )

    def create_task(self, coroutine: Awaitable) -> asyncio.Task:
        task = self.async_loop.create_task(coroutine)
        self.async_tasks.append(task)
        return task

    @property
    def _order_cancelation_request_successful_mock_response(self):
        return {"txhash": "79DBF373DE9C534EE2DC9D009F32B850DA8D0C73833FAA0FD52C6AE8989EC659",  # noqa: mock
                "raw_log": "[]"}  # noqa: mock

    @property
    def order_creation_request_successful_mock_response(self):
        return {"txhash": "017C130E3602A48E5C9D661CAC657BF1B79262D4B71D5C25B1DA62DE2338DA0E",  # noqa: mock
                "raw_log": "[]"}  # noqa: mock

    def test_calculate_quantums(self):
        result = DydxPerpetualV4Client.calculate_quantums(10, -2, 10)
        self.assertEqual(result, 1000)

    def test_calculate_subticks(self):
        result = DydxPerpetualV4Client.calculate_subticks(10, -2, -9, 1000000)
        self.assertEqual(result, 100000000000000)

    @patch(
        "hummingbot.connector.derivative.dydx_v4_perpetual.data_sources.dydx_v4_data_source.DydxPerpetualV4Client.send_tx_sync_mode")
    async def test_cancel_order(self, send_tx_sync_mode_mock):
        send_tx_sync_mode_mock.return_value = self._order_cancelation_request_successful_mock_response
        result = await (self.v4_client.cancel_order(
            client_id=11,
            clob_pair_id=15,
            order_flags=CONSTANTS.ORDER_FLAGS_LONG_TERM,
            good_til_block_time=int(time.time()) + CONSTANTS.ORDER_EXPIRATION
        ))

        self.assertIn("txhash", result)

    @patch(
        "hummingbot.connector.derivative.dydx_v4_perpetual.data_sources.dydx_v4_data_source.DydxPerpetualV4Client.send_tx_sync_mode")
    async def test_place_order(self, send_tx_sync_mode_mock):
        send_tx_sync_mode_mock.return_value = self.order_creation_request_successful_mock_response
        result = await (self.v4_client.place_order(
            market=self.trading_pair,
            type="LIMIT",
            side="BUY",
            price=10,
            size=1,
            client_id=11,
            post_only=False,
        ))

        self.assertIn("txhash", result)

    async def test_query_account(self):
        sequence, acccount_number = await (self.v4_client.query_account())
        self.assertEqual(acccount_number, 33356)

    def test__init__without_secret(self):
        with self.assertRaises(ValueError) as e:
            self.v4_client = DydxPerpetualV4Client(
                '',
                self._dydx_v4_chain_address,
                self.exchange
            )
            self.assertEqual(str(e.exception), "Mnemonic words count is not valid (0)")

    def test_atomic_sequence_generator_basic(self):
        """Test basic functionality of AtomicSequenceGenerator."""
        generator = AtomicSequenceGenerator(10)
        
        # Test initial sequence generation
        self.assertEqual(generator.next(), 10)
        self.assertEqual(generator.next(), 11)
        self.assertEqual(generator.next(), 12)
        
        # Test current value retrieval
        self.assertEqual(generator.get_current(), 13)
        
        # Test set value
        generator.set_value(100)
        self.assertEqual(generator.next(), 100)
        self.assertEqual(generator.get_current(), 101)

    def test_atomic_sequence_generator_thread_safety(self):
        """Test thread safety of AtomicSequenceGenerator."""
        generator = AtomicSequenceGenerator(0)
        num_threads = 10
        operations_per_thread = 1000
        sequences = []
        sequences_lock = threading.Lock()
        
        def worker():
            thread_sequences = []
            for _ in range(operations_per_thread):
                seq = generator.next()
                thread_sequences.append(seq)
            
            with sequences_lock:
                sequences.extend(thread_sequences)
        
        # Create and start threads
        threads = []
        for _ in range(num_threads):
            thread = threading.Thread(target=worker)
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        # Verify results
        expected_count = num_threads * operations_per_thread
        self.assertEqual(len(sequences), expected_count)
        
        # Check for duplicates - should have none
        unique_sequences = set(sequences)
        self.assertEqual(len(unique_sequences), expected_count)
        
        # Verify range is correct (0 to expected_count - 1)
        self.assertEqual(min(sequences), 0)
        self.assertEqual(max(sequences), expected_count - 1)

    def test_get_sequence_thread_safety(self):
        """Test that get_sequence method is thread-safe."""
        # Create a separate client instance for this test
        test_client = DydxPerpetualV4Client(
            self.secret_phrase,
            self._dydx_v4_chain_address,
            self.exchange
        )
        
        num_threads = 5
        operations_per_thread = 500
        sequences = []
        sequences_lock = threading.Lock()
        
        def worker():
            thread_sequences = []
            for _ in range(operations_per_thread):
                seq = test_client.get_sequence()
                thread_sequences.append(seq)
            
            with sequences_lock:
                sequences.extend(thread_sequences)
        
        # Create and start threads
        threads = []
        for _ in range(num_threads):
            thread = threading.Thread(target=worker)
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        # Verify results
        expected_count = num_threads * operations_per_thread
        self.assertEqual(len(sequences), expected_count)
        
        # Check for duplicates - should have none
        unique_sequences = set(sequences)
        self.assertEqual(len(unique_sequences), expected_count, 
                        f"Found {len(sequences) - len(unique_sequences)} duplicate sequences!")
        
        # Verify range is correct (0 to expected_count - 1)
        self.assertEqual(min(sequences), 0)
        self.assertEqual(max(sequences), expected_count - 1)

    def test_get_sequence_atomic_operation(self):
        """Test that get_sequence performs atomic read-modify-write operations."""
        # This test uses concurrent.futures to simulate high concurrency
        test_client = DydxPerpetualV4Client(
            self.secret_phrase,
            self._dydx_v4_chain_address,
            self.exchange
        )
        
        def get_sequence_wrapper():
            return test_client.get_sequence()
        
        # Use ThreadPoolExecutor to create high concurrency
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            # Submit 1000 concurrent sequence requests
            futures = [executor.submit(get_sequence_wrapper) for _ in range(1000)]
            
            # Collect all results
            sequences = [future.result() for future in concurrent.futures.as_completed(futures)]
        
        # Verify no duplicates
        self.assertEqual(len(sequences), 1000)
        self.assertEqual(len(set(sequences)), 1000, "Detected duplicate sequences in concurrent execution!")
        
        # Verify sequential nature
        sequences.sort()
        expected_sequences = list(range(1000))
        self.assertEqual(sequences, expected_sequences)

    async def test_sequence_initialization_from_blockchain(self):
        """Test that sequence is properly initialized from blockchain account query."""
        # Mock the account query response
        with patch.object(self.v4_client, 'query_account') as mock_query:
            mock_query.return_value = (12345, 98765)  # (sequence, account_number)
            
            # Initialize the trading account
            await self.v4_client.initialize_trading_account()
            
            # Verify sequence starts from blockchain value
            first_sequence = self.v4_client.get_sequence()
            self.assertEqual(first_sequence, 12345)
            
            # Verify next sequence is incremented
            second_sequence = self.v4_client.get_sequence()
            self.assertEqual(second_sequence, 12346)
