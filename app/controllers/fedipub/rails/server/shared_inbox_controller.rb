# rbs_inline: enabled

require 'fediverse/inbox'

module Fedipub
  module Rails
    module Server
      class SharedInboxController < Fedipub::Rails::ServerController
        include Fedipub::Rails::Server::VerifySignature
        include Fedipub::Rails::Server::InboxPayload

        skip_after_action :verify_authorized
        skip_before_action :verify_request_signature!
        before_action :skip_unknown_actor_delete!
        before_action :verify_http_signature!
        before_action :validate_content_type!

        # POST /federation/inbox
        def create
          payload = payload_from_params
          return head inbox_response_status(Fedipub::Utils::ResponseCodes::UNPROCESSABLE_CONTENT) unless payload
          return head inbox_response_status(:unauthorized) unless actor_match?(payload)

          result = Fediverse::Inbox.dispatch_request(payload, actor_id: nil)
          Fedipub.logger.info { "[SharedInbox] dispatch_request result: #{result.inspect} for activity #{payload['id']}" }

          render_inbox_result(payload, result)
        end

        private

        def validate_content_type!
          head :unsupported_media_type unless supported_inbox_content_type?
        end
      end
    end
  end
end
